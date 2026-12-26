/*
 * bench_xdp_vs_tcpip.c — Comparativo Real: Q64P XDP ("IPv7") vs IPv4/IPv6-TCP & Pilha TCP/IP do Kernel Linux
 *
 * Mede na mesma CPU (Intel Xeon, RDTSCP + CLOCK_MONOTONIC):
 *  Parte A (Anel L2, 10,24M frames Ethernet reais — custo puro de inspecao/descarte):
 *    1. Q64P XDP Otimizado (EtherType 0x88B5, nibble 7, 1 XOR 64-bit, 0 LOCK)
 *    2. Filtro IPv4 + TCP completo (IHL variavel + checksum IPv4 + proto TCP + IP/porta)
 *    3. Filtro IPv6 + TCP completo (versao + next-header + IP 128-bit + porta)
 *  Parte B (Pilha real do Kernel Linux — sk_buff + IPv4 + UDP/TCP + syscall, 100k pacotes):
 *    4. Kernel Linux UDP/IPv4 (SOCK_DGRAM loopback, 95B/pkt)
 *    5. Kernel Linux TCP/IPv4 (SOCK_STREAM + TCP_NODELAY loopback, 95B/pkt)
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>

enum { XDP_DROP = 1, XDP_PASS = 2 };

struct sim_xdp_md {
    uint8_t *data;
    uint8_t *data_end;
};

struct ethhdr_s {
    uint8_t h_dest[6];
    uint8_t h_source[6];
    uint16_t h_proto;
};

struct ipv4_hdr_s {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
};

struct ipv6_hdr_s {
    uint32_t ver_tc_fl;
    uint16_t payload_len;
    uint8_t  nexthdr;
    uint8_t  hop_limit;
    uint64_t saddr_hi;
    uint64_t saddr_lo;
    uint64_t daddr_hi;
    uint64_t daddr_lo;
};

struct tcp_hdr_s {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack_seq;
    uint16_t flags;
    uint16_t window;
    uint16_t check;
    uint16_t urg_ptr;
};

struct q64p_wire_s {
    uint64_t src_ip;
    uint64_t src_geo;
    uint64_t dst_geo;
    uint64_t dst_ip;
    uint64_t first_hop_geo;
    uint64_t port;
    uint64_t payload_len;
    uint64_t framer;
    uint64_t guardian_ctrl_0;
    uint64_t guardian_ctrl_1;
} __attribute__((packed));

#define ETH_P_IPV4        0x0800U
#define ETH_P_IPV6        0x86DDU
#define ETH_P_Q64P        0x88B5U
#define Q64P_VERSION      7U
#define Q64P_WIRE         80U
#define GUARDIAN_EXPECTED 0x5144365000000001ULL

static inline uint16_t be16(uint16_t x) { return __builtin_bswap16(x); }
static inline uint32_t be32(uint32_t x) { return __builtin_bswap32(x); }
static inline uint64_t be64(uint64_t x) { return __builtin_bswap64(x); }

static inline double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline uint64_t rdtsc_begin(void) {
    unsigned int aux; _mm_lfence(); return __rdtscp(&aux);
}
static inline uint64_t rdtsc_end(void) {
    unsigned int aux; uint64_t t = __rdtscp(&aux); _mm_lfence(); return t;
}

static uint64_t g_stats[4] __attribute__((aligned(64)));

/* IPv4 RFC 1071 header checksum */
static inline uint16_t ipv4_checksum(const void *hdr, size_t len_bytes) {
    const uint16_t *w = (const uint16_t *)hdr;
    uint32_t sum = 0;
    for (size_t i = 0; i < len_bytes / 2; ++i) sum += w[i];
    while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum);
}

/* 1. Q64P XDP Otimizado (1 XOR de 64 bits, 0 LOCK no PERCPU_ARRAY) */
static __attribute__((noinline)) int filter_q64p_xdp(const struct sim_xdp_md *ctx) {
    uint8_t *data = ctx->data;
    uint8_t *end  = ctx->data_end;
    struct ethhdr_s *eth = (struct ethhdr_s *)data;
    if ((uint8_t *)(eth + 1) > end) return XDP_PASS;
    if (be16(eth->h_proto) != ETH_P_Q64P) { g_stats[2]++; return XDP_PASS; }
    uint8_t *p = (uint8_t *)(eth + 1);
    if (p + 1 + Q64P_WIRE > end) { g_stats[3]++; return XDP_DROP; }
    if ((p[0] >> 4) != Q64P_VERSION) { g_stats[3]++; return XDP_DROP; }
    struct q64p_wire_s *h = (struct q64p_wire_s *)(p + 1);
    if ((be64(h->guardian_ctrl_0) ^ GUARDIAN_EXPECTED) != 0ULL) {
        g_stats[1]++;
        return XDP_DROP;
    }
    g_stats[0]++;
    return XDP_PASS;
}

/* 2. Filtro IPv4 + TCP realista (IHL variavel + checksum + proto TCP + regra IP/porta) */
static const uint32_t BANNED_V4_IP = 0x0A000099U;
static const uint16_t TARGET_PORT  = 443U;

static __attribute__((noinline)) int filter_ipv4_tcp(const struct sim_xdp_md *ctx) {
    uint8_t *data = ctx->data;
    uint8_t *end  = ctx->data_end;
    struct ethhdr_s *eth = (struct ethhdr_s *)data;
    if ((uint8_t *)(eth + 1) > end) return XDP_DROP;
    if (be16(eth->h_proto) != ETH_P_IPV4) { g_stats[2]++; return XDP_PASS; }

    struct ipv4_hdr_s *ip = (struct ipv4_hdr_s *)(eth + 1);
    if ((uint8_t *)(ip + 1) > end) { g_stats[3]++; return XDP_DROP; }
    if ((ip->ver_ihl >> 4) != 4U) { g_stats[3]++; return XDP_DROP; }

    size_t ihl_bytes = (size_t)(ip->ver_ihl & 0x0FU) * 4U;
    if (ihl_bytes < 20U || (uint8_t *)ip + ihl_bytes > end) { g_stats[3]++; return XDP_DROP; }
    if (ipv4_checksum(ip, ihl_bytes) != 0U) { g_stats[3]++; return XDP_DROP; }
    if (ip->protocol != 6U) { g_stats[2]++; return XDP_PASS; }

    struct tcp_hdr_s *tcp = (struct tcp_hdr_s *)((uint8_t *)ip + ihl_bytes);
    if ((uint8_t *)(tcp + 1) > end) { g_stats[3]++; return XDP_DROP; }

    if (be32(ip->saddr) == BANNED_V4_IP || be16(tcp->dst_port) != TARGET_PORT) {
        g_stats[1]++;
        return XDP_DROP;
    }
    g_stats[0]++;
    return XDP_PASS;
}

/* 3. Filtro IPv6 + TCP realista (versao + next_hdr + IP 128-bit + porta TCP) */
static const uint64_t BANNED_V6_HI = 0x20010DB800000000ULL;
static const uint64_t BANNED_V6_LO = 0x0000000000000099ULL;

static __attribute__((noinline)) int filter_ipv6_tcp(const struct sim_xdp_md *ctx) {
    uint8_t *data = ctx->data;
    uint8_t *end  = ctx->data_end;
    struct ethhdr_s *eth = (struct ethhdr_s *)data;
    if ((uint8_t *)(eth + 1) > end) return XDP_DROP;
    if (be16(eth->h_proto) != ETH_P_IPV6) { g_stats[2]++; return XDP_PASS; }

    struct ipv6_hdr_s *ip6 = (struct ipv6_hdr_s *)(eth + 1);
    if ((uint8_t *)(ip6 + 1) > end) { g_stats[3]++; return XDP_DROP; }
    if ((be32(ip6->ver_tc_fl) >> 28) != 6U) { g_stats[3]++; return XDP_DROP; }
    if (ip6->nexthdr != 6U) { g_stats[2]++; return XDP_PASS; }

    struct tcp_hdr_s *tcp = (struct tcp_hdr_s *)(ip6 + 1);
    if ((uint8_t *)(tcp + 1) > end) { g_stats[3]++; return XDP_DROP; }

    if ((be64(ip6->saddr_hi) == BANNED_V6_HI && be64(ip6->saddr_lo) == BANNED_V6_LO) ||
        be16(tcp->dst_port) != TARGET_PORT) {
        g_stats[1]++;
        return XDP_DROP;
    }
    g_stats[0]++;
    return XDP_PASS;
}

typedef struct {
    double mpps;
    double ns_per_pkt;
    double cyc_per_pkt;
    uint64_t pass_cnt;
    uint64_t drop_cnt;
} metric_t;

typedef int (*filter_fn_t)(const struct sim_xdp_md *);

static metric_t bench_l2_ring(filter_fn_t fn, struct sim_xdp_md *ring, size_t ring_n, size_t rounds) {
    memset(g_stats, 0, sizeof(g_stats));
    for (size_t i = 0; i < ring_n; ++i) (void)fn(&ring[i]);
    memset(g_stats, 0, sizeof(g_stats));

    size_t drops = 0;
    double t0 = now_sec();
    uint64_t c0 = rdtsc_begin();
    for (size_t r = 0; r < rounds; ++r) {
        for (size_t i = 0; i < ring_n; ++i) {
            drops += (fn(&ring[i]) == XDP_DROP);
        }
        __asm__ volatile("" : "+r"(ring) :: "memory");
    }
    uint64_t c1 = rdtsc_end();
    double t1 = now_sec();
    (void)drops;

    double total = (double)rounds * (double)ring_n;
    double dt = t1 - t0;
    metric_t m = { total / (dt * 1e6), (dt * 1e9) / total, (double)(c1 - c0) / total, g_stats[0], g_stats[1] };
    return m;
}

/* ============================================================================
 * Parte B: Pilha REAL do Kernel Linux (UDP/IPv4 e TCP/IPv4, 95B/pkt)
 * ============================================================================ */
typedef struct {
    int fd;
    size_t n_pkts;
    size_t pkt_len;
    size_t drops;
    size_t passes;
} srv_arg_t;

static void *udp_kernel_server(void *arg) {
    srv_arg_t *a = (srv_arg_t *)arg;
    uint8_t buf[128];
    uint64_t want = be64(GUARDIAN_EXPECTED);
    for (size_t i = 0; i < a->n_pkts; ++i) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(a->fd, buf, sizeof(buf), 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 95) break;
        uint64_t g;
        memcpy(&g, buf + 79, 8);
        if (g == want) a->passes++; else a->drops++;
        if (((i + 1U) % 64U) == 0U || i + 1U == a->n_pkts) {
            const uint8_t ack = 'A';
            if (sendto(a->fd, &ack, sizeof(ack), 0,
                       (struct sockaddr *)&peer, peer_len) != (ssize_t)sizeof(ack)) {
                break;
            }
        }
    }
    return NULL;
}

static metric_t bench_kernel_udp(size_t n_pkts) {
    int srv = socket(AF_INET, SOCK_DGRAM, 0);
    int cli = socket(AF_INET, SOCK_DGRAM, 0);
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(srv, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
    if (setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        perror("setsockopt(SO_RCVTIMEO)");
        close(cli);
        close(srv);
        exit(EXIT_FAILURE);
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    socklen_t alen = sizeof(addr);
    getsockname(srv, (struct sockaddr *)&addr, &alen);

    /* Acknowledge each batch so the loopback receive queue cannot overflow. */
    srv_arg_t sa = { srv, n_pkts, 95, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, udp_kernel_server, &sa);

    uint8_t pkt_ok[95] = {0}, pkt_bad[95] = {0};
    uint64_t g_ok = be64(GUARDIAN_EXPECTED), g_bad = be64(GUARDIAN_EXPECTED ^ 1ULL);
    memcpy(pkt_ok + 79, &g_ok, 8);
    memcpy(pkt_bad + 79, &g_bad, 8);

    double t0 = now_sec();
    uint64_t c0 = rdtsc_begin();
    for (size_t i = 0; i < n_pkts; ++i) {
        const uint8_t *p = ((i & 3U) == 0U) ? pkt_bad : pkt_ok;
        if (sendto(cli, p, 95, 0, (struct sockaddr *)&addr, sizeof(addr)) != 95) {
            perror("sendto(UDP benchmark)");
            break;
        }
        if (((i + 1U) % 64U) == 0U || i + 1U == n_pkts) {
            uint8_t ack;
            if (recvfrom(cli, &ack, sizeof(ack), 0, NULL, NULL) != (ssize_t)sizeof(ack)) {
                perror("recvfrom(UDP benchmark ACK)");
                break;
            }
        }
    }
    pthread_join(th, NULL);
    uint64_t c1 = rdtsc_end();
    double t1 = now_sec();
    close(cli); close(srv);

    if (sa.passes + sa.drops != n_pkts) {
        fprintf(stderr, "UDP benchmark incomplete: received %zu of %zu packets\n",
                sa.passes + sa.drops, n_pkts);
        exit(EXIT_FAILURE);
    }

    double dt = t1 - t0;
    metric_t m = { (double)n_pkts / (dt * 1e6), (dt * 1e9) / (double)n_pkts,
                   (double)(c1 - c0) / (double)n_pkts, sa.passes, sa.drops };
    return m;
}

static void *tcp_kernel_server(void *arg) {
    srv_arg_t *a = (srv_arg_t *)arg;
    int conn = accept(a->fd, NULL, NULL);
    int one = 1;
    setsockopt(conn, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    uint8_t buf[95];
    uint64_t want = be64(GUARDIAN_EXPECTED);
    for (size_t i = 0; i < a->n_pkts; ++i) {
        size_t got = 0;
        while (got < 95) {
            ssize_t n = recv(conn, buf + got, 95 - got, 0);
            if (n <= 0) goto out;
            got += (size_t)n;
        }
        uint64_t g;
        memcpy(&g, buf + 79, 8);
        if (g == want) a->passes++; else a->drops++;
        uint8_t ack = (g == want) ? 'K' : 'D';
        if (send(conn, &ack, 1, 0) != 1) goto out;
    }
out:
    close(conn);
    return NULL;
}

static metric_t bench_kernel_tcp_rtt(size_t n_pkts) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    listen(srv, 1);
    socklen_t alen = sizeof(addr);
    getsockname(srv, (struct sockaddr *)&addr, &alen);

    srv_arg_t sa = { srv, n_pkts, 95, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, tcp_kernel_server, &sa);

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    connect(cli, (struct sockaddr *)&addr, sizeof(addr));

    uint8_t pkt_ok[95] = {0}, pkt_bad[95] = {0}, ack = 0;
    uint64_t g_ok = be64(GUARDIAN_EXPECTED), g_bad = be64(GUARDIAN_EXPECTED ^ 1ULL);
    memcpy(pkt_ok + 79, &g_ok, 8);
    memcpy(pkt_bad + 79, &g_bad, 8);

    double t0 = now_sec();
    uint64_t c0 = rdtsc_begin();
    for (size_t i = 0; i < n_pkts; ++i) {
        const uint8_t *p = ((i & 3U) == 0U) ? pkt_bad : pkt_ok;
        if (send(cli, p, 95, 0) != 95) break;
        if (recv(cli, &ack, 1, 0) != 1) break;
    }
    pthread_join(th, NULL);
    uint64_t c1 = rdtsc_end();
    double t1 = now_sec();
    close(cli); close(srv);

    double dt = t1 - t0;
    metric_t m = { (double)n_pkts / (dt * 1e6), (dt * 1e9) / (double)n_pkts,
                   (double)(c1 - c0) / (double)n_pkts, sa.passes, sa.drops };
    return m;
}

static void *tcp_stream_server(void *arg) {
    srv_arg_t *a = (srv_arg_t *)arg;
    int conn = accept(a->fd, NULL, NULL);
    uint8_t buf[95 * 64];
    uint64_t want = be64(GUARDIAN_EXPECTED);
    size_t total = a->n_pkts * 95;
    size_t done = 0, carry = 0;
    while (done < total) {
        ssize_t n = recv(conn, buf + carry, sizeof(buf) - carry, 0);
        if (n <= 0) break;
        size_t avail = carry + (size_t)n;
        size_t off = 0;
        while (off + 95 <= avail) {
            uint64_t g;
            memcpy(&g, buf + off + 79, 8);
            if (g == want) a->passes++; else a->drops++;
            off += 95;
            done += 95;
        }
        carry = avail - off;
        if (carry) memmove(buf, buf + off, carry);
    }
    close(conn);
    return NULL;
}

static metric_t bench_kernel_tcp_stream(size_t n_pkts) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    listen(srv, 1);
    socklen_t alen = sizeof(addr);
    getsockname(srv, (struct sockaddr *)&addr, &alen);

    srv_arg_t sa = { srv, n_pkts, 95, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, tcp_stream_server, &sa);

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    connect(cli, (struct sockaddr *)&addr, sizeof(addr));

    uint8_t pkt_ok[95] = {0}, pkt_bad[95] = {0};
    uint64_t g_ok = be64(GUARDIAN_EXPECTED), g_bad = be64(GUARDIAN_EXPECTED ^ 1ULL);
    memcpy(pkt_ok + 79, &g_ok, 8);
    memcpy(pkt_bad + 79, &g_bad, 8);

    double t0 = now_sec();
    uint64_t c0 = rdtsc_begin();
    for (size_t i = 0; i < n_pkts; ++i) {
        const uint8_t *p = ((i & 3U) == 0U) ? pkt_bad : pkt_ok;
        if (send(cli, p, 95, 0) != 95) break;
    }
    shutdown(cli, SHUT_WR);
    pthread_join(th, NULL);
    uint64_t c1 = rdtsc_end();
    double t1 = now_sec();
    close(cli); close(srv);

    double dt = t1 - t0;
    metric_t m = { (double)n_pkts / (dt * 1e6), (dt * 1e9) / (double)n_pkts,
                   (double)(c1 - c0) / (double)n_pkts, sa.passes, sa.drops };
    return m;
}

int main(void) {
    enum { RING_N = 2048, ROUNDS = 5000 }; /* 10,240,000 frames */
    uint8_t (*pool_q64)[128], (*pool_v4)[128], (*pool_v6)[128];
    struct sim_xdp_md *ring_q64, *ring_v4, *ring_v6;

    if (posix_memalign((void **)&pool_q64, 64, RING_N * 128) ||
        posix_memalign((void **)&pool_v4,  64, RING_N * 128) ||
        posix_memalign((void **)&pool_v6,  64, RING_N * 128) ||
        posix_memalign((void **)&ring_q64, 64, RING_N * sizeof(struct sim_xdp_md)) ||
        posix_memalign((void **)&ring_v4,  64, RING_N * sizeof(struct sim_xdp_md)) ||
        posix_memalign((void **)&ring_v6,  64, RING_N * sizeof(struct sim_xdp_md))) {
        return 1;
    }

    /* Populate identical 75% PASS / 25% DROP workload across all 3 L2 rings */
    for (size_t i = 0; i < RING_N; ++i) {
        bool banned = ((i & 3U) == 0U);

        /* Q64P IPv7 frame (95 bytes) */
        memset(pool_q64[i], 0, 128);
        ((struct ethhdr_s *)pool_q64[i])->h_proto = be16(ETH_P_Q64P);
        pool_q64[i][14] = (uint8_t)(Q64P_VERSION << 4);
        struct q64p_wire_s *qh = (struct q64p_wire_s *)(pool_q64[i] + 15);
        qh->guardian_ctrl_0 = be64(banned ? (GUARDIAN_EXPECTED ^ 1ULL) : GUARDIAN_EXPECTED);
        ring_q64[i].data = pool_q64[i];
        ring_q64[i].data_end = pool_q64[i] + 95;

        /* IPv4 + TCP frame (14 + 20 + 20 + 41 = 95 bytes) */
        memset(pool_v4[i], 0, 128);
        ((struct ethhdr_s *)pool_v4[i])->h_proto = be16(ETH_P_IPV4);
        struct ipv4_hdr_s *ip4 = (struct ipv4_hdr_s *)(pool_v4[i] + 14);
        ip4->ver_ihl = 0x45;
        ip4->tot_len = be16(81);
        ip4->ttl = 64;
        ip4->protocol = 6;
        ip4->saddr = be32(banned ? BANNED_V4_IP : (0x0A000001U + (uint32_t)i));
        ip4->daddr = be32(0x0A000002U);
        ip4->check = 0;
        ip4->check = ipv4_checksum(ip4, 20);
        struct tcp_hdr_s *t4 = (struct tcp_hdr_s *)(pool_v4[i] + 34);
        t4->src_port = be16(50000);
        t4->dst_port = be16(TARGET_PORT);
        ring_v4[i].data = pool_v4[i];
        ring_v4[i].data_end = pool_v4[i] + 95;

        /* IPv6 + TCP frame (14 + 40 + 20 + 21 = 95 bytes) */
        memset(pool_v6[i], 0, 128);
        ((struct ethhdr_s *)pool_v6[i])->h_proto = be16(ETH_P_IPV6);
        struct ipv6_hdr_s *ip6 = (struct ipv6_hdr_s *)(pool_v6[i] + 14);
        ip6->ver_tc_fl = be32(6U << 28);
        ip6->payload_len = be16(41);
        ip6->nexthdr = 6;
        ip6->hop_limit = 64;
        ip6->saddr_hi = be64(BANNED_V6_HI);
        ip6->saddr_lo = be64(banned ? BANNED_V6_LO : (1ULL + i));
        struct tcp_hdr_s *t6 = (struct tcp_hdr_s *)(pool_v6[i] + 54);
        t6->src_port = be16(50000);
        t6->dst_port = be16(TARGET_PORT);
        ring_v6[i].data = pool_v6[i];
        ring_v6[i].data_end = pool_v6[i] + 95;
    }

    printf("====================================================================================================\n");
    printf("BENCHMARK REAL: Q64P XDP (\"IPv7\") vs. Filtros IPv4/IPv6-TCP & Pilha TCP/IP Real do Kernel Linux\n");
    printf("Workload identico: 95 bytes/pacote | 75%% PASS / 25%% DROP\n");
    printf("====================================================================================================\n");

    metric_t m_xdp   = bench_l2_ring(filter_q64p_xdp, ring_q64, RING_N, ROUNDS);
    metric_t m_v4    = bench_l2_ring(filter_ipv4_tcp, ring_v4,  RING_N, ROUNDS);
    metric_t m_v6    = bench_l2_ring(filter_ipv6_tcp, ring_v6,  RING_N, ROUNDS);
    metric_t m_k_tcp_st  = bench_kernel_tcp_stream(100000);
    metric_t m_k_udp     = bench_kernel_udp(50000);
    metric_t m_k_tcp_rtt = bench_kernel_tcp_rtt(20000);

    printf("\n%-42s | %10s | %11s | %11s | %10s\n",
           "Camada / Protocolo", "Taxa", "ns / pkt", "cyc / pkt", "Q64P XDP x");
    printf("-------------------------------------------+------------+-------------+-------------+-----------\n");
    printf("%-42s | %7.2f Mp | %8.2f ns | %8.2f cy | %8.1fx\n",
           "1. Q64P XDP Otimizado (Anel L2, 10,24M)", m_xdp.mpps, m_xdp.ns_per_pkt, m_xdp.cyc_per_pkt, 1.0);
    printf("%-42s | %7.2f Mp | %8.2f ns | %8.2f cy | %8.1fx\n",
           "2. Filtro IPv6+TCP (Anel L2, 10,24M)", m_v6.mpps, m_v6.ns_per_pkt, m_v6.cyc_per_pkt, m_xdp.mpps / m_v6.mpps);
    printf("%-42s | %7.2f Mp | %8.2f ns | %8.2f cy | %8.1fx\n",
           "3. Filtro IPv4+TCP+cksum (Anel L2, 10,24M)", m_v4.mpps, m_v4.ns_per_pkt, m_v4.cyc_per_pkt, m_xdp.mpps / m_v4.mpps);
    printf("%-42s | %7.3f Mp | %8.0f ns | %8.0f cy | %8.0fx\n",
           "4. Kernel Linux TCP/IP stream (100k pkts)", m_k_tcp_st.mpps, m_k_tcp_st.ns_per_pkt, m_k_tcp_st.cyc_per_pkt, m_xdp.mpps / m_k_tcp_st.mpps);
    printf("%-42s | %7.3f Mp | %8.0f ns | %8.0f cy | %8.0fx\n",
           "5. Kernel Linux UDP/IPv4 (50k pkts)", m_k_udp.mpps, m_k_udp.ns_per_pkt, m_k_udp.cyc_per_pkt, m_xdp.mpps / m_k_udp.mpps);
    printf("%-42s | %7.3f Mp | %8.0f ns | %8.0f cy | %8.0fx\n",
           "6. Kernel Linux TCP/IP req-ACK (20k pkts)", m_k_tcp_rtt.mpps, m_k_tcp_rtt.ns_per_pkt, m_k_tcp_rtt.cyc_per_pkt, m_xdp.mpps / m_k_tcp_rtt.mpps);

    printf("\n[VERIFICACAO 75%% PASS / 25%% DROP]\n");
    printf("  Q64P XDP: pass=%" PRIu64 " drop=%" PRIu64 " | IPv4+TCP: pass=%" PRIu64 " drop=%" PRIu64 " | IPv6+TCP: pass=%" PRIu64 " drop=%" PRIu64 "\n",
           m_xdp.pass_cnt, m_xdp.drop_cnt, m_v4.pass_cnt, m_v4.drop_cnt, m_v6.pass_cnt, m_v6.drop_cnt);
    printf("  Kernel TCP stream: pass=%" PRIu64 " drop=%" PRIu64 " | Kernel TCP RTT: pass=%" PRIu64 " drop=%" PRIu64 "\n",
           m_k_tcp_st.pass_cnt, m_k_tcp_st.drop_cnt, m_k_tcp_rtt.pass_cnt, m_k_tcp_rtt.drop_cnt);

    free(pool_q64); free(pool_v4); free(pool_v6);
    free(ring_q64); free(ring_v4); free(ring_v6);
    return 0;
}
