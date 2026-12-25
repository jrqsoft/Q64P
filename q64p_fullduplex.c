/*
 * q64p_fullduplex.c — Q64P Full-Duplex Pinned-Core L2 Benchmark (C11)
 *
 * Demonstrates core pinning ("core sequestration") with separate L2 caches:
 *  - Core A (TX dedicated): encrypts + stamps Guardian 64-bit tag in its own L2
 *  - Core B (RX dedicated): verifies Guardian tag + decrypts in its own L2
 *  - Assumes NIC hardware handles banned-origin early drop (guardian_ctrl_0)
 *  - Zero false sharing: each core owns 64-byte aligned context & L2-hot buffers
 *
 * Public proof-of-concept benchmark (unaudited public cipher).
 * MIT License — Copyright (c) 2026 Queiroz / JRQ Soft
 */

#define _GNU_SOURCE

#include "q64p_header.h"

#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const uint64_t FMIX_C1     = 0xff51afd7ed558ccdULL;
static const uint64_t FMIX_C2     = 0xc4ceb9fe1a85ec53ULL;
static const uint64_t FMIX_C1_INV = 0x4f74430c22a54005ULL;
static const uint64_t FMIX_C2_INV = 0x9cb4b2f8129337dbULL;
static const uint64_t SECRET_MASK = 0xCAFEBABE1337C0DEULL;

static volatile uint64_t g_sink = 0;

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

typedef struct __attribute__((aligned(64))) {
    uint64_t table[128];
    uint64_t key;
} q64p_ctx_t;

static void init_ctx(q64p_ctx_t *ctx) {
    uint64_t x = 0x51F7A9C30D2E6841ULL;
    for (size_t i = 0; i < 128; ++i) {
        x ^= (x >> 12);
        x ^= (x << 25);
        x ^= (x >> 27);
        ctx->table[i] = x * 0x2545F4914F6CDD1DULL;
    }
    ctx->key = 0xA5A55A5AF0F00F0FULL;
}

static inline uint64_t guardian_tag(const q64p_wire_header_t *hdr,
                                    const uint64_t *cipher,
                                    size_t nblocks) {
    uint64_t acc = hdr->src_ip ^ hdr->dst_ip ^ hdr->port ^
                   hdr->payload_len ^ hdr->framer ^ SECRET_MASK;
    acc = fmix64_diffuse(acc);
    for (size_t i = 0; i < nblocks; ++i) {
        acc ^= cipher[i];
        acc = rotl64(acc, 17) * FMIX_C1;
    }
    return fmix64_diffuse(acc);
}

/* Stream kernels (L2-hot 256 KiB) */
static void engine_a_enc(const q64p_ctx_t *ctx, const uint64_t *in, uint64_t *out, size_t n) {
    const uint64_t key = ctx->key;
    for (size_t i = 0; i < n; ++i) {
        uint64_t t = ctx->table[(i * 3U) & 127U];
        out[i] = fmix64_diffuse(rotl64(in[i] ^ t, (unsigned)((t ^ key) & 63U)));
    }
}

static void engine_a_dec(const q64p_ctx_t *ctx, const uint64_t *in, uint64_t *out, size_t n) {
    const uint64_t key = ctx->key;
    for (size_t i = 0; i < n; ++i) {
        uint64_t t = ctx->table[(i * 3U) & 127U];
        out[i] = rotr64(fmix64_undiffuse(in[i]), (unsigned)((t ^ key) & 63U)) ^ t;
    }
}

static void hybrid_enc(const q64p_ctx_t *ctx, uint64_t iv,
                       const uint64_t *in, uint64_t *out, size_t n) {
    const uint64_t key = ctx->key;
    uint64_t prev = iv;
    for (size_t i = 0; i < n; ++i) {
        uint64_t t = ctx->table[(i * 3U) & 127U];
        uint64_t c = fmix64_diffuse(rotl64((in[i] ^ prev) ^ t, (unsigned)((t ^ key) & 63U)));
        out[i] = c;
        prev = c;
    }
}

static void hybrid_dec(const q64p_ctx_t *ctx, uint64_t iv,
                       const uint64_t *in, uint64_t *out, size_t n) {
    const uint64_t key = ctx->key;
    uint64_t prev = iv;
    for (size_t i = 0; i < n; ++i) {
        uint64_t t = ctx->table[(i * 3U) & 127U];
        uint64_t c = in[i];
        out[i] = (rotr64(fmix64_undiffuse(c), (unsigned)((t ^ key) & 63U)) ^ t) ^ prev;
        prev = c;
    }
}

typedef enum {
    MODE_STREAM_ENGINE_A = 0,
    MODE_PACKET_1400B_HYBRID = 1
} bench_mode_t;

typedef struct __attribute__((aligned(64))) {
    int cpu_id;
    bool is_tx;
    bench_mode_t mode;
    size_t iters;
    size_t nblocks;
    pthread_barrier_t *barrier;
    q64p_ctx_t ctx;
    uint64_t *in_buf;
    uint64_t *out_buf;
    q64p_header_t hdr;
    double elapsed_sec;
    uint64_t checksum;
} worker_t;

static void pin_current_thread(int cpu_id) {
#ifdef __linux__
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu_id, &cpuset);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
#else
    (void)cpu_id;
#endif
}

static void run_worker_body(worker_t *w) {
    uint64_t acc = 0;
    double t0 = now_sec();
    if (w->mode == MODE_STREAM_ENGINE_A) {
        for (size_t it = 0; it < w->iters; ++it) {
            if (w->is_tx) {
                engine_a_enc(&w->ctx, w->in_buf, w->out_buf, w->nblocks);
            } else {
                engine_a_dec(&w->ctx, w->in_buf, w->out_buf, w->nblocks);
            }
            acc ^= w->out_buf[(it * 131U) % w->nblocks];
        }
    } else {
        /* 1400B MTU packet (175 x 8B blocks) + 80B wire header + Guardian 64-bit MAC */
        for (size_t it = 0; it < w->iters; ++it) {
            if (w->is_tx) {
                w->hdr.wire.framer = 0x5151000000000000ULL + it;
                hybrid_enc(&w->ctx, w->hdr.wire.framer, w->in_buf, w->out_buf, w->nblocks);
                w->hdr.wire.guardian_ctrl_1 = guardian_tag(&w->hdr.wire, w->out_buf, w->nblocks);
                acc ^= w->hdr.wire.guardian_ctrl_1;
            } else {
                uint64_t tag = guardian_tag(&w->hdr.wire, w->in_buf, w->nblocks);
                if (tag == w->hdr.wire.guardian_ctrl_1) {
                    hybrid_dec(&w->ctx, w->hdr.wire.framer, w->in_buf, w->out_buf, w->nblocks);
                    acc ^= w->out_buf[0];
                }
            }
            __asm__ volatile("" : : "r"(w->out_buf) : "memory");
        }
    }
    w->elapsed_sec = now_sec() - t0;
    w->checksum = acc;
}

static void *worker_thread(void *arg) {
    worker_t *w = (worker_t *)arg;
    pin_current_thread(w->cpu_id);
    /* Warm up private L1/L2 cache before barrier */
    worker_t warm = *w;
    warm.iters = (w->mode == MODE_STREAM_ENGINE_A) ? 4 : 200;
    run_worker_body(&warm);

    pthread_barrier_wait(w->barrier);
    run_worker_body(w);
    return NULL;
}

static void pick_two_distinct_cpus(int *cpu_tx, int *cpu_rx) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu >= 4) {
        /* On 2-physical-core / 4-thread Xeon topology, CPU 0 and CPU 2 have separate L2 caches */
        *cpu_tx = 0;
        *cpu_rx = 2;
    } else if (ncpu >= 2) {
        *cpu_tx = 0;
        *cpu_rx = 1;
    } else {
        *cpu_tx = 0;
        *cpu_rx = 0;
    }
}

static void setup_worker(worker_t *w, int cpu, bool is_tx, bench_mode_t mode,
                         size_t nblocks, size_t iters, pthread_barrier_t *bar) {
    memset(w, 0, sizeof(*w));
    w->cpu_id = cpu;
    w->is_tx = is_tx;
    w->mode = mode;
    w->nblocks = nblocks;
    w->iters = iters;
    w->barrier = bar;
    init_ctx(&w->ctx);

    size_t bytes = nblocks * sizeof(uint64_t);
    if (posix_memalign((void **)&w->in_buf, 64, bytes) != 0 ||
        posix_memalign((void **)&w->out_buf, 64, bytes) != 0) {
        fprintf(stderr, "Allocation failed\n");
        exit(1);
    }
    for (size_t i = 0; i < nblocks; ++i) {
        w->in_buf[i] = i * 0x9E3779B97F4A7C15ULL ^ (is_tx ? 0x1111111111111111ULL : 0x2222222222222222ULL);
    }

    w->hdr.wire.src_ip = 0x0A00000100000001ULL;
    w->hdr.wire.dst_ip = 0x0A00000200000002ULL;
    w->hdr.wire.port = 64051ULL;
    w->hdr.wire.payload_len = bytes;
    w->hdr.wire.framer = 0x5151000000000001ULL;

    if (mode == MODE_PACKET_1400B_HYBRID && !is_tx) {
        /* Pre-encrypt RX input packet + valid Guardian tag */
        uint64_t *tmp = NULL;
        if (posix_memalign((void **)&tmp, 64, bytes) != 0) exit(1);
        hybrid_enc(&w->ctx, w->hdr.wire.framer, w->in_buf, tmp, nblocks);
        memcpy(w->in_buf, tmp, bytes);
        free(tmp);
        w->hdr.wire.guardian_ctrl_1 = guardian_tag(&w->hdr.wire, w->in_buf, nblocks);
    }
}

static void run_comparison(const char *title, bench_mode_t mode,
                           size_t nblocks, size_t iters, int cpu_tx, int cpu_rx) {
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 2);

    worker_t tx, rx;
    setup_worker(&tx, cpu_tx, true, mode, nblocks, iters, &bar);
    setup_worker(&rx, cpu_rx, false, mode, nblocks, iters, &bar);

    double bytes_per_dir = (double)nblocks * 8.0 * (double)iters;

    /* 1) Single-core sequential (TX then RX on CPU 0) */
    pin_current_thread(cpu_tx);
    double t0_seq = now_sec();
    run_worker_body(&tx);
    run_worker_body(&rx);
    double dt_seq = now_sec() - t0_seq;
    double seq_gb_s = (2.0 * bytes_per_dir / 1e9) / dt_seq;
    g_sink ^= tx.checksum ^ rx.checksum;

    /* 2) Dual-core pinned full-duplex (TX on cpu_tx + RX on cpu_rx simultaneously) */
    pthread_t th_tx, th_rx;
    double t0_fd = now_sec();
    pthread_create(&th_tx, NULL, worker_thread, &tx);
    pthread_create(&th_rx, NULL, worker_thread, &rx);
    pthread_join(th_tx, NULL);
    pthread_join(th_rx, NULL);
    double wall_fd = (tx.elapsed_sec > rx.elapsed_sec) ? tx.elapsed_sec : rx.elapsed_sec;
    (void)t0_fd;

    double tx_gb_s = (bytes_per_dir / 1e9) / tx.elapsed_sec;
    double rx_gb_s = (bytes_per_dir / 1e9) / rx.elapsed_sec;
    double agg_gb_s = (2.0 * bytes_per_dir / 1e9) / wall_fd;
    double speedup = agg_gb_s / seq_gb_s;
    g_sink ^= tx.checksum ^ rx.checksum;

    printf("\n--- %s ---\n", title);
    printf("  1-Core Sequential (TX+RX):        %6.2f GB/s (%6.1f Gbps) | wall %.3f s\n",
           seq_gb_s, seq_gb_s * 8.0, dt_seq);
    printf("  2-Core Pinned Full-Duplex (L2+L2):%6.2f GB/s (%6.1f Gbps) | wall %.3f s  [%.2fx speedup!]\n",
           agg_gb_s, agg_gb_s * 8.0, wall_fd, speedup);
    printf("    -> Core %d (TX dedicated):       %6.2f GB/s (%6.1f Gbps)%s\n",
           cpu_tx, tx_gb_s, tx_gb_s * 8.0,
           (mode == MODE_PACKET_1400B_HYBRID) ? "" : "");
    printf("    -> Core %d (RX dedicated):       %6.2f GB/s (%6.1f Gbps)\n",
           cpu_rx, rx_gb_s, rx_gb_s * 8.0);
    if (mode == MODE_PACKET_1400B_HYBRID) {
        printf("    -> Aggregate Packet Rate:       %6.2f Mpps (TX %.2f + RX %.2f Mpps)\n",
               (2.0 * (double)iters / 1e6) / wall_fd,
               ((double)iters / 1e6) / tx.elapsed_sec,
               ((double)iters / 1e6) / rx.elapsed_sec);
    }

    free(tx.in_buf); free(tx.out_buf);
    free(rx.in_buf); free(rx.out_buf);
    pthread_barrier_destroy(&bar);
}

int main(void) {
    int cpu_tx = 0, cpu_rx = 0;
    pick_two_distinct_cpus(&cpu_tx, &cpu_rx);

    printf("=========================================================================\n");
    printf("Q64P — Full-Duplex Pinned-Core L2 Benchmark (TX Core %d + RX Core %d)\n",
           cpu_tx, cpu_rx);
    printf("NIC Offload Model: Banned IPs dropped in NIC; CPU cores locked to L2\n");
    printf("=========================================================================\n");

    /* 1) Stream L2-hot 256 KiB (32,768 blocks x 8B) x 4,000 iters = 1 GiB/direction */
    run_comparison("L2-Hot Stream (256 KiB/core, Engine A +fmix64, 1 GiB TX + 1 GiB RX)",
                   MODE_STREAM_ENGINE_A, 32768, 4000, cpu_tx, cpu_rx);

    /* 2) Packet 1400B MTU (175 blocks x 8B) x 400,000 pkts = 560 MB TX + 560 MB RX */
    run_comparison("Full 1400B MTU Packets (80B Header + Guardian MAC + Hybrid CBC+fmix64)",
                   MODE_PACKET_1400B_HYBRID, 175, 400000, cpu_tx, cpu_rx);

    return 0;
}
