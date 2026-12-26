/*
 * q64p_demo_udp.c — Q64P Real 80-Byte Wire Header Encapsulated in UDP (C11)
 *
 * Demonstrates Q64P running over a live localhost UDP socket in C11 using:
 *  - Exact 80-byte q64p_wire_header_t on the wire (from q64p_header.h)
 *  - 64-byte aligned q64p_header_t in RAM for L2/NIC processing
 *  - Public Hybrid engine (CBC + per-frame IV in `framer` + Table step 3 + fmix64)
 *  - Encrypt-then-MAC integrity check via 64-bit `guardian_ctrl_1` (drops before decrypt)
 *  - Early banned-origin XOR drop via `guardian_ctrl_0`
 *
 * Public demonstration only (unaudited cipher). Do not use for production secrets.
 * MIT License — Copyright (c) 2026 Queiroz / JRQ Soft
 */

#define _POSIX_C_SOURCE 200809L

#include "q64p_header.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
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

#define Q64P_MAX_PAYLOAD 1400U
#define Q64P_MAX_WIRE    (sizeof(q64p_wire_header_t) + Q64P_MAX_PAYLOAD)
#define Q64P_SOCKET_TIMEOUT_SEC 5

static const uint64_t FMIX_C1      = 0xff51afd7ed558ccdULL;
static const uint64_t FMIX_C2      = 0xc4ceb9fe1a85ec53ULL;
static const uint64_t FMIX_C1_INV  = 0x4f74430c22a54005ULL;
static const uint64_t FMIX_C2_INV  = 0x9cb4b2f8129337dbULL;
static const uint64_t SECRET_MASK  = 0xCAFEBABE1337C0DEULL;
static const uint64_t BANNED_IP    = 0x0A00009900000099ULL;

typedef enum {
    Q64P_OK = 0,
    Q64P_DROP_SIZE = 1,
    Q64P_DROP_BANNED = 2,
    Q64P_DROP_CORRUPT = 3
} q64p_status_t;

typedef struct __attribute__((aligned(64))) {
    uint64_t table[128];
    uint64_t key;
} q64p_ctx_t;

static inline double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline uint64_t rotl64(uint64_t x, unsigned r) {
    r &= 63U;
    return r ? ((x << r) | (x >> (64U - r))) : x;
}

static inline uint64_t rotr64(uint64_t x, unsigned r) {
    r &= 63U;
    return r ? ((x >> r) | (x << (64U - r))) : x;
}

static inline uint64_t fmix64_diffuse(uint64_t x) {
    x ^= x >> 33; x *= FMIX_C1;
    x ^= x >> 33; x *= FMIX_C2;
    x ^= x >> 33;
    return x;
}

static inline uint64_t fmix64_undiffuse(uint64_t x) {
    x ^= x >> 33; x *= FMIX_C2_INV;
    x ^= x >> 33; x *= FMIX_C1_INV;
    x ^= x >> 33;
    return x;
}

static void q64p_init_demo_ctx(q64p_ctx_t *ctx) {
    uint64_t x = 0x51F7A9C30D2E6841ULL;
    for (size_t i = 0; i < 128; ++i) {
        x ^= (x >> 12);
        x ^= (x << 25);
        x ^= (x >> 27);
        ctx->table[i] = x * 0x2545F4914F6CDD1DULL;
    }
    ctx->key = 0xA5A55A5AF0F00F0FULL;
}

static uint64_t compute_guardian_tag(const q64p_wire_header_t *hdr,
                                     const uint64_t *cipher_blocks,
                                     size_t nblocks) {
    uint64_t acc = hdr->src_ip ^ hdr->src_geo ^ hdr->dst_geo ^ hdr->dst_ip ^
                   hdr->first_hop_geo ^ hdr->port ^ hdr->payload_len ^
                   hdr->framer ^ hdr->guardian_ctrl_0 ^ SECRET_MASK;
    acc = fmix64_diffuse(acc);
    for (size_t i = 0; i < nblocks; ++i) {
        acc ^= cipher_blocks[i];
        acc = rotl64(acc, 17) * FMIX_C1;
    }
    return fmix64_diffuse(acc);
}

static size_t q64p_build_packet(const q64p_ctx_t *ctx,
                                uint64_t src_ip,
                                uint64_t framer_nonce,
                                const uint8_t *payload,
                                size_t payload_len,
                                uint8_t *wire_out) {
    size_t padded_len = ((payload_len + 7U) / 8U) * 8U;
    size_t nblocks = padded_len / 8U;

    q64p_header_t hdr = {0};
    hdr.wire.src_ip          = src_ip;
    hdr.wire.src_geo         = 0ULL; /* privacy / hidden */
    hdr.wire.dst_geo         = 0x0055530000000001ULL;
    hdr.wire.dst_ip          = 0x0A00000200000002ULL;
    hdr.wire.first_hop_geo   = 0x0042520000000051ULL; /* carrier first-hop stamp */
    hdr.wire.port            = 64051ULL;
    hdr.wire.payload_len     = payload_len;
    hdr.wire.framer          = framer_nonce;
    hdr.wire.guardian_ctrl_0 = src_ip ^ SECRET_MASK;

    uint64_t plain_blocks[Q64P_MAX_PAYLOAD / 8U] = {0};
    uint64_t cipher_blocks[Q64P_MAX_PAYLOAD / 8U] = {0};
    if (payload_len > 0) {
        memcpy(plain_blocks, payload, payload_len);
    }

    uint64_t prev = framer_nonce;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ ctx->key) & 63U);
        uint64_t c = fmix64_diffuse(rotl64((plain_blocks[i] ^ prev) ^ t, r));
        cipher_blocks[i] = c;
        prev = c;
    }

    hdr.wire.guardian_ctrl_1 = compute_guardian_tag(&hdr.wire, cipher_blocks, nblocks);

    memcpy(wire_out, &hdr.wire, sizeof(q64p_wire_header_t));
    if (padded_len > 0) {
        memcpy(wire_out + sizeof(q64p_wire_header_t), cipher_blocks, padded_len);
    }
    return sizeof(q64p_wire_header_t) + padded_len;
}

static q64p_status_t q64p_receive_packet(const q64p_ctx_t *ctx,
                                         const uint8_t *wire_in,
                                         size_t wire_len,
                                         uint8_t *payload_out,
                                         size_t *payload_len_out) {
    if (wire_len < sizeof(q64p_wire_header_t)) {
        return Q64P_DROP_SIZE;
    }

    q64p_header_t hdr = {0};
    memcpy(&hdr.wire, wire_in, sizeof(q64p_wire_header_t));

    /* 1. Fast XOR banned-origin drop before touching payload */
    if (((hdr.wire.guardian_ctrl_0 ^ (BANNED_IP ^ SECRET_MASK)) == 0ULL) ||
        hdr.wire.src_ip == BANNED_IP) {
        return Q64P_DROP_BANNED;
    }

    /* 2. Exact expected wire-size check */
    if (hdr.wire.payload_len > Q64P_MAX_PAYLOAD) {
        return Q64P_DROP_SIZE;
    }
    size_t padded_len = ((size_t)(hdr.wire.payload_len + 7ULL) / 8U) * 8U;
    if (wire_len != sizeof(q64p_wire_header_t) + padded_len) {
        return Q64P_DROP_SIZE;
    }

    size_t nblocks = padded_len / 8U;
    uint64_t cipher_blocks[Q64P_MAX_PAYLOAD / 8U] = {0};
    uint64_t plain_blocks[Q64P_MAX_PAYLOAD / 8U] = {0};
    if (padded_len > 0) {
        memcpy(cipher_blocks, wire_in + sizeof(q64p_wire_header_t), padded_len);
    }

    /* 3. Encrypt-then-MAC: verify Guardian tag BEFORE decrypting */
    uint64_t expected_tag = compute_guardian_tag(&hdr.wire, cipher_blocks, nblocks);
    if (expected_tag != hdr.wire.guardian_ctrl_1) {
        return Q64P_DROP_CORRUPT;
    }

    /* 4. Decrypt verified payload */
    uint64_t prev = hdr.wire.framer;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ ctx->key) & 63U);
        uint64_t c = cipher_blocks[i];
        plain_blocks[i] = (rotr64(fmix64_undiffuse(c), r) ^ t) ^ prev;
        prev = c;
    }

    if (hdr.wire.payload_len > 0) {
        memcpy(payload_out, plain_blocks, (size_t)hdr.wire.payload_len);
    }
    *payload_len_out = (size_t)hdr.wire.payload_len;
    return Q64P_OK;
}

typedef struct {
    int sock_fd;
    q64p_ctx_t ctx;
    size_t total_expected;
    size_t ok_count;
    size_t drop_banned;
    size_t drop_corrupt;
    size_t drop_size;
    uint8_t last_text[Q64P_MAX_PAYLOAD];
    size_t last_text_len;
} server_state_t;

static void *udp_server_thread(void *arg) {
    server_state_t *st = (server_state_t *)arg;
    uint8_t rx_buf[Q64P_MAX_WIRE];
    uint8_t plain_buf[Q64P_MAX_PAYLOAD];

    for (size_t i = 0; i < st->total_expected; ++i) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(st->sock_fd, rx_buf, sizeof(rx_buf), 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                perror("recvfrom(Q64P server)");
            }
            break;
        }

        size_t plen = 0;
        q64p_status_t status = q64p_receive_packet(&st->ctx, rx_buf, (size_t)n, plain_buf, &plen);
        uint8_t ack = 'D';
        if (status == Q64P_OK) {
            st->ok_count++;
            ack = 'K';
            if (i == 0 && plen <= sizeof(st->last_text)) {
                memcpy(st->last_text, plain_buf, plen);
                st->last_text_len = plen;
            }
        } else if (status == Q64P_DROP_BANNED) {
            st->drop_banned++;
            ack = 'B';
        } else if (status == Q64P_DROP_CORRUPT) {
            st->drop_corrupt++;
            ack = 'C';
        } else {
            st->drop_size++;
            ack = 'S';
        }
        (void)sendto(st->sock_fd, &ack, 1, 0, (struct sockaddr *)&peer, peer_len);
    }
    return NULL;
}

static uint8_t send_and_wait_ack(int client_fd, const struct sockaddr_in *dst,
                                 const uint8_t *pkt, size_t pkt_len) {
    uint8_t ack = 0;
    if (sendto(client_fd, pkt, pkt_len, 0, (const struct sockaddr *)dst, sizeof(*dst)) < 0) {
        return 0;
    }
    if (recvfrom(client_fd, &ack, 1, 0, NULL, NULL) != 1) {
        return 0;
    }
    return ack;
}

int main(int argc, char **argv) {
    enum { BURST_FRAMES = 5000 };
    const size_t TEST_FRAMES = 5;
    const char *message = "Q64P C11 over UDP — 80-byte wire header + Encrypt-then-MAC";
    bool message_mode = false;
    if (argc == 3 && strcmp(argv[1], "--message") == 0) {
        message = argv[2];
        message_mode = true;
        if (strlen(message) > Q64P_MAX_PAYLOAD) {
            fprintf(stderr, "Message exceeds the %u-byte payload limit\n",
                    Q64P_MAX_PAYLOAD);
            return 2;
        }
    } else if (argc != 1) {
        fprintf(stderr, "Usage: %s [--message TEXT]\n", argv[0]);
        return 2;
    }

    int srv_fd = socket(AF_INET, SOCK_DGRAM, 0);
    int cli_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (srv_fd < 0 || cli_fd < 0) {
        perror("socket");
        return 1;
    }

    struct timeval socket_timeout = {
        .tv_sec = Q64P_SOCKET_TIMEOUT_SEC,
        .tv_usec = 0
    };
    if (setsockopt(srv_fd, SOL_SOCKET, SO_RCVTIMEO, &socket_timeout,
                   sizeof(socket_timeout)) < 0 ||
        setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &socket_timeout,
                   sizeof(socket_timeout)) < 0) {
        perror("setsockopt(SO_RCVTIMEO)");
        close(cli_fd);
        close(srv_fd);
        return 1;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return 1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(srv_fd, (struct sockaddr *)&addr, &alen) < 0) {
        perror("getsockname");
        return 1;
    }

    server_state_t st = {0};
    st.sock_fd = srv_fd;
    st.total_expected = message_mode ? 1U : TEST_FRAMES + BURST_FRAMES;
    q64p_init_demo_ctx(&st.ctx);

    pthread_t th;
    if (pthread_create(&th, NULL, udp_server_thread, &st) != 0) {
        perror("pthread_create");
        return 1;
    }

    q64p_ctx_t cli_ctx;
    q64p_init_demo_ctx(&cli_ctx);

    uint8_t wire_a[Q64P_MAX_WIRE], wire_b[Q64P_MAX_WIRE];
    bool all_ok = true;
    const uint64_t valid_ip = 0x0A00000100000001ULL;

    if (message_mode) {
        size_t wire_len = q64p_build_packet(&cli_ctx, valid_ip, 1001ULL,
                                            (const uint8_t *)message,
                                            strlen(message), wire_a);
        uint8_t ack = send_and_wait_ack(cli_fd, &addr, wire_a, wire_len);
        pthread_join(th, NULL);
        bool delivered = ack == 'K' && st.ok_count == 1 &&
                         st.last_text_len == strlen(message) &&
                         memcmp(st.last_text, message, st.last_text_len) == 0;
        close(cli_fd);
        close(srv_fd);
        printf("Q64P localhost UDP trigger: %s; %zu-byte payload delivered and verified\n",
               delivered ? "PASS" : "FAIL", st.last_text_len);
        return delivered ? 0 : 1;
    }

    /* Test 1: Text round-trip */
    size_t len1 = q64p_build_packet(&cli_ctx, valid_ip, 1001ULL,
                                    (const uint8_t *)message, strlen(message), wire_a);
    bool t1 = (send_and_wait_ack(cli_fd, &addr, wire_a, len1) == 'K');

    /* Test 2: Identical plaintext with different framer nonce -> distinct wire ciphertext */
    size_t len2 = q64p_build_packet(&cli_ctx, valid_ip, 1002ULL,
                                    (const uint8_t *)message, strlen(message), wire_b);
    bool t2_distinct = (len1 == len2) &&
                       (memcmp(wire_a + sizeof(q64p_wire_header_t),
                               wire_b + sizeof(q64p_wire_header_t),
                               len1 - sizeof(q64p_wire_header_t)) != 0);
    bool t2 = t2_distinct && (send_and_wait_ack(cli_fd, &addr, wire_b, len2) == 'K');

    /* Test 3: Empty payload */
    size_t len3 = q64p_build_packet(&cli_ctx, valid_ip, 1003ULL, NULL, 0, wire_a);
    bool t3 = (len3 == 80U) && (send_and_wait_ack(cli_fd, &addr, wire_a, len3) == 'K');

    /* Test 4: Corrupted ciphertext byte -> dropped before decrypt (Encrypt-then-MAC) */
    wire_b[len2 - 1] ^= 0xFF;
    bool t4 = (send_and_wait_ack(cli_fd, &addr, wire_b, len2) == 'C');

    /* Test 5: Banned origin -> early XOR drop */
    size_t len5 = q64p_build_packet(&cli_ctx, BANNED_IP, 1005ULL,
                                    (const uint8_t *)"blocked", 7, wire_a);
    bool t5 = (send_and_wait_ack(cli_fd, &addr, wire_a, len5) == 'B');

    /* Test 6: Burst UDP throughput (5,000 x 1400B MTU frames with ACK) */
    uint8_t payload_mtu[Q64P_MAX_PAYLOAD];
    for (size_t i = 0; i < sizeof(payload_mtu); ++i) payload_mtu[i] = (uint8_t)(i & 0xFFU);

    double t0 = now_sec();
    size_t burst_ok = 0;
    for (size_t i = 0; i < BURST_FRAMES; ++i) {
        size_t wlen = q64p_build_packet(&cli_ctx, valid_ip, 2000ULL + i,
                                        payload_mtu, sizeof(payload_mtu), wire_a);
        if (send_and_wait_ack(cli_fd, &addr, wire_a, wlen) == 'K') {
            burst_ok++;
        }
    }
    double dt = now_sec() - t0;
    bool t6 = (burst_ok == BURST_FRAMES);

    pthread_join(th, NULL);
    close(cli_fd);
    close(srv_fd);

    bool t7 = (st.last_text_len == strlen(message)) &&
              (memcmp(st.last_text, message, strlen(message)) == 0);
    bool t8 = (st.drop_corrupt == 1 && st.drop_banned == 1 && st.ok_count == 3 + BURST_FRAMES);

    printf("=========================================================================\n");
    printf("Q64P — Live C11 UDP Encapsulation Demo (80B Wire Header + 1400B MTU)\n");
    printf("=========================================================================\n");
    printf("[%s] Text round-trip over UDP (80B wire header)\n", t1 ? "PASS" : "FAIL");
    printf("[%s] Per-frame framer IV/nonce produces distinct ciphertext\n", t2 ? "PASS" : "FAIL");
    printf("[%s] Empty payload frame (exact 80 bytes on wire)\n", t3 ? "PASS" : "FAIL");
    printf("[%s] Corrupted frame rejected before decrypt (Encrypt-then-MAC)\n", t4 ? "PASS" : "FAIL");
    printf("[%s] Banned origin dropped early via XOR guardian\n", t5 ? "PASS" : "FAIL");
    printf("[%s] Server decrypted exact original message\n", t7 ? "PASS" : "FAIL");
    printf("[%s] Drop counters verified (ok=%zu, corrupt=%zu, banned=%zu)\n",
           t8 ? "PASS" : "FAIL", st.ok_count, st.drop_corrupt, st.drop_banned);
    printf("[%s] UDP burst (%d x 1400B + ACK): %.2f MiB/s (%.0f pkt/s in %.3f s)\n",
           t6 ? "PASS" : "FAIL", BURST_FRAMES,
           ((double)BURST_FRAMES * (double)Q64P_MAX_PAYLOAD / (1024.0 * 1024.0)) / dt,
           (double)BURST_FRAMES / dt, dt);

    all_ok = t1 && t2 && t3 && t4 && t5 && t6 && t7 && t8;
    printf("RESULT: %s\n", all_ok ? "ALL 8 TESTS PASSED" : "FAILURE");
    return all_ok ? 0 : 1;
}
