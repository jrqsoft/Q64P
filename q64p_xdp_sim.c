/*
 * q64p_xdp_sim.c — Simulador completo + Benchmark (10M pacotes) para q64p_xdp.c
 *
 * Injeta frames Ethernet reais (14B ethhdr + 1B versão/flags + 80B q64p_wire BE + payload)
 * na lógica exata do q64p_filter, validando todas as 6 classes de pacotes,
 * os 4 contadores do mapa PERCPU_ARRAY e comparando Original (com LOCK) vs Otimizado (sem LOCK).
 */

#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <x86intrin.h>

typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;

enum xdp_action { XDP_ABORTED = 0, XDP_DROP, XDP_PASS, XDP_TX, XDP_REDIRECT };

struct sim_xdp_md {
    void *data;
    void *data_end;
};

struct ethhdr_packed {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __u16 h_proto;
} __attribute__((packed));

struct ethhdr_fast {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __u16 h_proto;
};

struct q64p_wire_packed {
    __u64 src_ip;
    __u64 src_geo;
    __u64 dst_geo;
    __u64 dst_ip;
    __u64 first_hop_geo;
    __u64 port;
    __u64 payload_len;
    __u64 framer;
    __u64 guardian_ctrl_0;
    __u64 guardian_ctrl_1;
} __attribute__((packed));

#define ETH_P_Q64P        0x88B5U
#define ETH_P_IPV4        0x0800U
#define ETH_P_IPV6        0x86DDU
#define Q64P_VERSION      7U
#define Q64P_WIRE         80U
#define GUARDIAN_EXPECTED 0x5144365000000001ULL

static inline __u16 to_be16(__u16 x) { return __builtin_bswap16(x); }
static inline __u64 to_be64(__u64 x) { return __builtin_bswap64(x); }

static inline double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline uint64_t rdtsc_begin(void) {
    unsigned int aux;
    _mm_lfence();
    return __rdtscp(&aux);
}
static inline uint64_t rdtsc_end(void) {
    unsigned int aux;
    uint64_t t = __rdtscp(&aux);
    _mm_lfence();
    return t;
}

/* Simulated PERCPU_ARRAY map (aligned to 64B cache line) */
static __u64 g_stats[4] __attribute__((aligned(64)));

static inline __u64 *sim_map_lookup(__u32 idx) {
    return (idx < 4) ? &g_stats[idx] : NULL;
}

/* 1) Exact mirror of user's original q64p_xdp.c (with __sync_fetch_and_add LOCK) */
static __attribute__((noinline)) int q64p_filter_original(const struct sim_xdp_md *ctx) {
    void *data = ctx->data;
    void *data_end = ctx->data_end;

    struct ethhdr_packed *eth = (struct ethhdr_packed *)data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (to_be16(eth->h_proto) != ETH_P_Q64P) {
        __u64 *v = sim_map_lookup(2);
        if (v) __sync_fetch_and_add(v, 1);
        return XDP_PASS;
    }

    __u8 *p = (__u8 *)(eth + 1);
    if ((void *)(p + 1 + Q64P_WIRE) > data_end) {
        __u64 *v = sim_map_lookup(3);
        if (v) __sync_fetch_and_add(v, 1);
        return XDP_DROP;
    }

    if ((p[0] >> 4) != Q64P_VERSION) {
        __u64 *v = sim_map_lookup(3);
        if (v) __sync_fetch_and_add(v, 1);
        return XDP_DROP;
    }

    struct q64p_wire_packed *h = (struct q64p_wire_packed *)(p + 1);
    __u64 g = to_be64(h->guardian_ctrl_0);
    if ((g ^ GUARDIAN_EXPECTED) != 0) {
        __u64 *v = sim_map_lookup(1);
        if (v) __sync_fetch_and_add(v, 1);
        return XDP_DROP;
    }

    __u64 *v = sim_map_lookup(0);
    if (v) __sync_fetch_and_add(v, 1);
    return XDP_PASS;
}

/* 2) Optimized version (no LOCK on PERCPU_ARRAY + aligned ethhdr) */
static __attribute__((noinline)) int q64p_filter_optimized(const struct sim_xdp_md *ctx) {
    void *data = ctx->data;
    void *data_end = ctx->data_end;

    struct ethhdr_fast *eth = (struct ethhdr_fast *)data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (to_be16(eth->h_proto) != ETH_P_Q64P) {
        __u64 *v = sim_map_lookup(2);
        if (v) (*v)++;
        return XDP_PASS;
    }

    __u8 *p = (__u8 *)(eth + 1);
    if ((void *)(p + 1 + Q64P_WIRE) > data_end) {
        __u64 *v = sim_map_lookup(3);
        if (v) (*v)++;
        return XDP_DROP;
    }

    if ((p[0] >> 4) != Q64P_VERSION) {
        __u64 *v = sim_map_lookup(3);
        if (v) (*v)++;
        return XDP_DROP;
    }

    struct q64p_wire_packed *h = (struct q64p_wire_packed *)(p + 1);
    __u64 g = to_be64(h->guardian_ctrl_0);
    if ((g ^ GUARDIAN_EXPECTED) != 0) {
        __u64 *v = sim_map_lookup(1);
        if (v) (*v)++;
        return XDP_DROP;
    }

    __u64 *v = sim_map_lookup(0);
    if (v) (*v)++;
    return XDP_PASS;
}

/* Packet builder helpers */
static size_t build_q64p_eth_frame(__u8 *buf, __u8 version, __u8 flags, __u64 guardian_ctrl_0) {
    memset(buf, 0, 128);
    struct ethhdr_fast *eth = (struct ethhdr_fast *)buf;
    eth->h_dest[0] = 0xDE; eth->h_dest[5] = 0x01;
    eth->h_source[0] = 0xAA; eth->h_source[5] = 0x51;
    eth->h_proto = to_be16(ETH_P_Q64P);

    buf[14] = (__u8)((version << 4) | (flags & 0x0FU));
    struct q64p_wire_packed *h = (struct q64p_wire_packed *)(buf + 15);
    h->src_ip = to_be64(0x0A00000100000001ULL);
    h->dst_ip = to_be64(0x0A00000200000002ULL);
    h->port = to_be64(64051ULL);
    h->payload_len = to_be64(16ULL);
    h->framer = to_be64(0x5151000000000001ULL);
    h->guardian_ctrl_0 = to_be64(guardian_ctrl_0);
    h->guardian_ctrl_1 = to_be64(0xCAFEBABE1337C0DEULL);
    return 14 + 1 + Q64P_WIRE + 16; /* 111 bytes */
}

static size_t build_legacy_eth_frame(__u8 *buf, __u16 ethertype, size_t total_len) {
    memset(buf, 0, 128);
    struct ethhdr_fast *eth = (struct ethhdr_fast *)buf;
    eth->h_proto = to_be16(ethertype);
    return total_len;
}

static const char *act_name(int a) {
    return a == XDP_PASS ? "XDP_PASS" : (a == XDP_DROP ? "XDP_DROP" : "OTHER");
}

typedef int (*xdp_fn_t)(const struct sim_xdp_md *);

static void bench_xdp(const char *label, xdp_fn_t fn,
                      struct sim_xdp_md *ring, size_t ring_n, size_t rounds) {
    memset(g_stats, 0, sizeof(g_stats));
    /* Warmup */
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

    double total = (double)rounds * (double)ring_n;
    double dt = t1 - t0;
    printf("%-34s | %6.2f Mpps | %5.2f ns/pkt | %5.2f cyc/pkt | stats=[pass:%" PRIu64 ", drop:%" PRIu64 ", leg:%" PRIu64 ", bad:%" PRIu64 "]\n",
           label, total / (dt * 1e6), (dt * 1e9) / total,
           (double)(c1 - c0) / total,
           g_stats[0], g_stats[1], g_stats[2], g_stats[3]);
    (void)drops;
}

int main(void) {
    printf("===================================================================================\n");
    printf("Q64P XDP (\"IPv7\") — Functional Packet Simulation & 10M-Packet L2 Ring Benchmark\n");
    printf("===================================================================================\n");

    __u8 f_valid[128], f_bad_guard[128], f_ipv4[128], f_ipv6[128], f_trunc[128], f_bad_ver[128];
    size_t l_valid = build_q64p_eth_frame(f_valid, 7, 0, GUARDIAN_EXPECTED);
    size_t l_badg  = build_q64p_eth_frame(f_bad_guard, 7, 0, GUARDIAN_EXPECTED ^ 1ULL);
    size_t l_ipv4  = build_legacy_eth_frame(f_ipv4, ETH_P_IPV4, 64);
    size_t l_ipv6  = build_legacy_eth_frame(f_ipv6, ETH_P_IPV6, 78);
    size_t l_trunc = 60; build_q64p_eth_frame(f_trunc, 7, 0, GUARDIAN_EXPECTED);
    size_t l_badv  = build_q64p_eth_frame(f_bad_ver, 4, 0, GUARDIAN_EXPECTED);

    struct { const char *name; __u8 *buf; size_t len; int expect; } cases[] = {
        { "1. Q64P IPv7 valido (guardian OK)     ", f_valid,     l_valid, XDP_PASS },
        { "2. Q64P IPv7 1-bit errado (guardian)  ", f_bad_guard, l_badg,  XDP_DROP },
        { "3. IPv4 legado (0x0800, intocado)     ", f_ipv4,      l_ipv4,  XDP_PASS },
        { "4. IPv6 legado (0x86DD, intocado)     ", f_ipv6,      l_ipv6,  XDP_PASS },
        { "5. Q64P truncado (60B < 95B min)      ", f_trunc,     l_trunc, XDP_DROP },
        { "6. EtherType 0x88B5 versao=4 (!=7)    ", f_bad_ver,   l_badv,  XDP_DROP },
    };

    memset(g_stats, 0, sizeof(g_stats));
    bool all_ok = true;
    for (size_t i = 0; i < 6; ++i) {
        struct sim_xdp_md ctx = { cases[i].buf, cases[i].buf + cases[i].len };
        int got_orig = q64p_filter_original(&ctx);
        bool ok = (got_orig == cases[i].expect);
        all_ok &= ok;
        printf("[%s] %s -> %s (esperado %s)\n",
               ok ? "PASS" : "FAIL", cases[i].name, act_name(got_orig), act_name(cases[i].expect));
    }
    bool counters_ok = (g_stats[0] == 1 && g_stats[1] == 1 && g_stats[2] == 2 && g_stats[3] == 2);
    all_ok &= counters_ok;
    printf("[%s] Contadores q64p_stats: pass=%" PRIu64 " drop=%" PRIu64 " legado=%" PRIu64 " malformado=%" PRIu64 " (esperado 1/1/2/2)\n",
           counters_ok ? "PASS" : "FAIL", g_stats[0], g_stats[1], g_stats[2], g_stats[3]);

    if (!all_ok) return 1;

    /* 10,000,000-packet L2 ring benchmark: 2048 frames (256 KiB in L2) x 5000 rounds = 10.24M pkts */
    enum { RING_N = 2048, ROUNDS = 5000 };
    __u8 (*frame_pool)[128] = NULL;
    struct sim_xdp_md *ring = NULL;
    if (posix_memalign((void **)&frame_pool, 64, RING_N * 128) != 0 ||
        posix_memalign((void **)&ring, 64, RING_N * sizeof(struct sim_xdp_md)) != 0) {
        return 1;
    }

    for (size_t i = 0; i < RING_N; ++i) {
        size_t m = i % 20;
        size_t len = 0;
        if (m < 5)       len = build_q64p_eth_frame(frame_pool[i], 7, 0, GUARDIAN_EXPECTED);        /* 25% Q64P pass */
        else if (m < 10) len = build_q64p_eth_frame(frame_pool[i], 7, 0, GUARDIAN_EXPECTED ^ (i+1));/* 25% Q64P drop */
        else if (m < 14) len = build_legacy_eth_frame(frame_pool[i], ETH_P_IPV4, 64);               /* 20% IPv4 */
        else if (m < 18) len = build_legacy_eth_frame(frame_pool[i], ETH_P_IPV6, 78);               /* 20% IPv6 */
        else             { build_q64p_eth_frame(frame_pool[i], 7, 0, GUARDIAN_EXPECTED); len = 60; }/* 10% malformed */
        ring[i].data = frame_pool[i];
        ring[i].data_end = frame_pool[i] + len;
    }

    printf("\n--- Benchmark Real no Anel L2 (2.048 frames x 5.000 voltas = 10,24M pacotes mistos) ---\n");
    bench_xdp("Original  (com LOCK no PERCPU)", q64p_filter_original, ring, RING_N, ROUNDS);
    bench_xdp("Otimizado (sem LOCK no PERCPU)", q64p_filter_optimized, ring, RING_N, ROUNDS);

    /* Pure Q64P DDoS drop flood (100% malicious Q64P packets -> XDP_DROP) */
    for (size_t i = 0; i < RING_N; ++i) {
        size_t len = build_q64p_eth_frame(frame_pool[i], 7, 0, GUARDIAN_EXPECTED ^ (i + 1));
        ring[i].data = frame_pool[i];
        ring[i].data_end = frame_pool[i] + len;
    }
    printf("\n--- Cenario DDoS Flood (100%% Q64P invalido -> XDP_DROP, 10,24M pacotes) ---\n");
    bench_xdp("Original  DDoS DROP (com LOCK)", q64p_filter_original, ring, RING_N, ROUNDS);
    bench_xdp("Otimizado DDoS DROP (sem LOCK)", q64p_filter_optimized, ring, RING_N, ROUNDS);

    free(frame_pool);
    free(ring);
    return 0;
}
