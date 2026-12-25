/*
 * q64p_bench.c — Q64P (Queiroz 64-bit Protocol) C11 Reference & Hardware Benchmark
 *
 * Public C11 benchmark and self-test harness for the public Q64P simulators and
 * wire/RAM header structures defined in q64p_header.h.
 *
 * Notice: This is a public proof-of-concept simulation using an unaudited cipher.
 * Do not use it to protect sensitive production data.
 *
 * MIT License — Copyright (c) 2026 Queiroz / JRQ Soft
 */

#define _POSIX_C_SOURCE 200809L

#include "q64p_header.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <x86intrin.h>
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
#define HAS_RDTSC 1
#else
static inline uint64_t rdtsc_begin(void) { return 0; }
static inline uint64_t rdtsc_end(void) { return 0; }
#define HAS_RDTSC 0
#endif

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

static volatile uint64_t g_sink = 0;

/* ============================================================================
 * Public Engine A: Table 128x64 (step 3, gcd(3,128)=1) + fmix64 diffusion
 * ============================================================================ */

static const uint64_t FMIX_C1     = 0xff51afd7ed558ccdULL;
static const uint64_t FMIX_C2     = 0xc4ceb9fe1a85ec53ULL;
static const uint64_t FMIX_C1_INV = 0x4f74430c22a54005ULL;
static const uint64_t FMIX_C2_INV = 0x9cb4b2f8129337dbULL;

static inline uint64_t fmix64_diffuse(uint64_t x) {
    x ^= x >> 33;
    x *= FMIX_C1;
    x ^= x >> 33;
    x *= FMIX_C2;
    x ^= x >> 33;
    return x;
}

/* Exact 1-op inverse: since 33 > 32, (x ^= x >> 33) is self-inverse. */
static inline uint64_t fmix64_undiffuse_fast(uint64_t x) {
    x ^= x >> 33;
    x *= FMIX_C2_INV;
    x ^= x >> 33;
    x *= FMIX_C1_INV;
    x ^= x >> 33;
    return x;
}

static inline uint64_t unxorshift_right_ref(uint64_t y, unsigned shift) {
    uint64_t x = y;
    for (int k = 0; k < 6; ++k) {
        x = y ^ (x >> shift);
    }
    return x;
}

static inline uint64_t fmix64_undiffuse_ref(uint64_t x) {
    x = unxorshift_right_ref(x, 33);
    x *= FMIX_C2_INV;
    x = unxorshift_right_ref(x, 33);
    x *= FMIX_C1_INV;
    x = unxorshift_right_ref(x, 33);
    return x;
}

typedef struct __attribute__((aligned(64))) {
    uint64_t table[128];
    uint64_t key;
} q64p_engine_a_t;

static void engine_a_encrypt_no_diff(const q64p_engine_a_t *ctx,
                                     const uint64_t *in, uint64_t *out, size_t nblocks) {
    const uint64_t key = ctx->key;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ key) & 63U);
        out[i] = rotl64(in[i] ^ t, r);
    }
}

static void engine_a_decrypt_no_diff(const q64p_engine_a_t *ctx,
                                     const uint64_t *in, uint64_t *out, size_t nblocks) {
    const uint64_t key = ctx->key;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ key) & 63U);
        out[i] = rotr64(in[i], r) ^ t;
    }
}

static void engine_a_encrypt_fmix(const q64p_engine_a_t *ctx,
                                  const uint64_t *in, uint64_t *out, size_t nblocks) {
    const uint64_t key = ctx->key;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ key) & 63U);
        out[i] = fmix64_diffuse(rotl64(in[i] ^ t, r));
    }
}

static void engine_a_decrypt_fmix(const q64p_engine_a_t *ctx,
                                  const uint64_t *in, uint64_t *out, size_t nblocks) {
    const uint64_t key = ctx->key;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ key) & 63U);
        out[i] = rotr64(fmix64_undiffuse_fast(in[i]), r) ^ t;
    }
}

/* ============================================================================
 * Public Engine B: CBC-chained ARX + Table 128x64 (matches TCP/IP demo)
 * ============================================================================ */

static const uint64_t ARX_ADD_CONST = 0x9E3779B97F4A7C15ULL;

typedef struct __attribute__((aligned(64))) {
    uint64_t table[128];
} q64p_engine_b_t;

static void engine_b_init_demo_table(q64p_engine_b_t *ctx) {
    uint64_t x = 0x51F7A9C30D2E6841ULL;
    for (size_t i = 0; i < 128; ++i) {
        x ^= (x >> 12);
        x ^= (x << 25);
        x ^= (x >> 27);
        ctx->table[i] = x * 0x2545F4914F6CDD1DULL;
    }
}

static void engine_b_encrypt_cbc(const q64p_engine_b_t *ctx, uint64_t iv,
                                 const uint64_t *in, uint64_t *out, size_t nblocks) {
    uint64_t prev = iv;
    for (size_t i = 0; i < nblocks; ++i) {
        uint64_t x = in[i] ^ prev;
        x ^= ctx->table[i & 127U];
        x = rotl64(x, 13);
        x += ARX_ADD_CONST;
        x ^= (x >> 29);
        out[i] = x;
        prev = x;
    }
}

/* Exact 2-op inverse: since 29*2 = 58 < 64 < 87, 2 shifts reverse x ^= x >> 29. */
static inline uint64_t unxorshift29_fast(uint64_t y) {
    y ^= (y >> 29);
    y ^= (y >> 58);
    return y;
}

static void engine_b_decrypt_cbc(const q64p_engine_b_t *ctx, uint64_t iv,
                                 const uint64_t *in, uint64_t *out, size_t nblocks) {
    uint64_t prev = iv;
    for (size_t i = 0; i < nblocks; ++i) {
        uint64_t c = in[i];
        uint64_t x = unxorshift29_fast(c);
        x -= ARX_ADD_CONST;
        x = rotr64(x, 13);
        x ^= ctx->table[i & 127U];
        out[i] = x ^ prev;
        prev = c;
    }
}

/* ============================================================================
 * Public Hybrid Engine: CBC + per-frame IV (framer) + Table (step 3) + fmix64
 * ============================================================================ */

static void engine_hybrid_encrypt(const q64p_engine_a_t *ctx, uint64_t iv,
                                  const uint64_t *in, uint64_t *out, size_t nblocks) {
    const uint64_t key = ctx->key;
    uint64_t prev = iv;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ key) & 63U);
        uint64_t c = fmix64_diffuse(rotl64((in[i] ^ prev) ^ t, r));
        out[i] = c;
        prev = c;
    }
}

static void engine_hybrid_decrypt(const q64p_engine_a_t *ctx, uint64_t iv,
                                  const uint64_t *in, uint64_t *out, size_t nblocks) {
    const uint64_t key = ctx->key;
    uint64_t prev = iv;
    for (size_t i = 0; i < nblocks; ++i) {
        size_t idx = (i * 3U) & 127U;
        uint64_t t = ctx->table[idx];
        unsigned r = (unsigned)((t ^ key) & 63U);
        uint64_t c = in[i];
        out[i] = (rotr64(fmix64_undiffuse_fast(c), r) ^ t) ^ prev;
        prev = c;
    }
}

static inline uint64_t q64p_guardian_tag(const q64p_wire_header_t *hdr,
                                         const uint64_t *cipher_blocks,
                                         size_t nblocks,
                                         uint64_t secret_mask) {
    uint64_t acc = hdr->src_ip ^ hdr->dst_ip ^ hdr->port ^ hdr->payload_len ^ hdr->framer ^ secret_mask;
    acc = fmix64_diffuse(acc);
    for (size_t i = 0; i < nblocks; ++i) {
        acc ^= cipher_blocks[i];
        acc = rotl64(acc, 17) * FMIX_C1;
    }
    return fmix64_diffuse(acc);
}

/* ============================================================================
 * Benchmark Infrastructure
 * ============================================================================ */

static double calibrate_tsc_ghz(void) {
#if HAS_RDTSC
    double t0 = now_sec();
    uint64_t c0 = rdtsc_begin();
    struct timespec req = { .tv_sec = 0, .tv_nsec = 150000000L };
    nanosleep(&req, NULL);
    uint64_t c1 = rdtsc_end();
    double t1 = now_sec();
    return (double)(c1 - c0) / ((t1 - t0) * 1e9);
#else
    return 0.0;
#endif
}

typedef struct {
    double gb_s;
    double cpb;
    double cycles_per_block;
    double ns_per_block;
} bench_result_t;

typedef void (*bench_fn_t)(const void *ctx, const uint64_t *in, uint64_t *out, size_t nblocks);

static void wrap_a_enc_nodiff(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_a_encrypt_no_diff((const q64p_engine_a_t *)c, i, o, n);
}
static void wrap_a_dec_nodiff(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_a_decrypt_no_diff((const q64p_engine_a_t *)c, i, o, n);
}
static void wrap_a_enc_fmix(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_a_encrypt_fmix((const q64p_engine_a_t *)c, i, o, n);
}
static void wrap_a_dec_fmix(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_a_decrypt_fmix((const q64p_engine_a_t *)c, i, o, n);
}
static void wrap_b_enc_cbc(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_b_encrypt_cbc((const q64p_engine_b_t *)c, 0x123456789ABCDEF0ULL, i, o, n);
}
static void wrap_b_dec_cbc(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_b_decrypt_cbc((const q64p_engine_b_t *)c, 0x123456789ABCDEF0ULL, i, o, n);
}
static void wrap_hybrid_enc(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_hybrid_encrypt((const q64p_engine_a_t *)c, 0x123456789ABCDEF0ULL, i, o, n);
}
static void wrap_hybrid_dec(const void *c, const uint64_t *i, uint64_t *o, size_t n) {
    engine_hybrid_decrypt((const q64p_engine_a_t *)c, 0x123456789ABCDEF0ULL, i, o, n);
}

static bench_result_t run_bench(bench_fn_t fn, const void *ctx,
                                const uint64_t *in, uint64_t *out,
                                size_t nblocks, double target_bytes) {
    size_t bytes = nblocks * sizeof(uint64_t);
    size_t iters = (size_t)(target_bytes / (double)bytes);
    if (iters < 3) iters = 3;

    fn(ctx, in, out, nblocks);
    g_sink ^= out[nblocks - 1];

    double best_dt = 1e30;
    uint64_t best_cycles = UINT64_MAX;

    for (int trial = 0; trial < 5; ++trial) {
        double t0 = now_sec();
        uint64_t c0 = rdtsc_begin();
        for (size_t it = 0; it < iters; ++it) {
            fn(ctx, in, out, nblocks);
            g_sink ^= out[(it * 131U) % nblocks];
        }
        uint64_t c1 = rdtsc_end();
        double t1 = now_sec();

        double dt = t1 - t0;
        uint64_t dc = c1 - c0;
        if (dt < best_dt) {
            best_dt = dt;
            best_cycles = dc;
        }
    }

    double total_bytes = (double)bytes * (double)iters;
    double total_blocks = (double)nblocks * (double)iters;
    bench_result_t r;
    r.gb_s = (total_bytes / 1e9) / best_dt;
    r.cpb = HAS_RDTSC ? ((double)best_cycles / total_bytes) : 0.0;
    r.cycles_per_block = HAS_RDTSC ? ((double)best_cycles / total_blocks) : 0.0;
    r.ns_per_block = (best_dt * 1e9) / total_blocks;
    return r;
}

static bool run_self_tests(const q64p_engine_a_t *ea, const q64p_engine_b_t *eb) {
    if ((FMIX_C1 * FMIX_C1_INV) != 1ULL || (FMIX_C2 * FMIX_C2_INV) != 1ULL) {
        fprintf(stderr, "FAIL: fmix64 modular inverse mismatch!\n");
        return false;
    }

    uint64_t s = 0xDEADBEEFCAFEBABEULL;
    for (int i = 0; i < 10000; ++i) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        uint64_t v = s * 0x2545F4914F6CDD1DULL;
        if (fmix64_undiffuse_fast(v) != fmix64_undiffuse_ref(v)) return false;
        if (fmix64_undiffuse_fast(fmix64_diffuse(v)) != v) return false;
        uint64_t shifted = v ^ (v >> 29);
        if (unxorshift29_fast(shifted) != v || unxorshift_right_ref(shifted, 29) != v) return false;
    }

    enum { N = 4096 };
    uint64_t plain[N], cipher[N], dec[N];
    for (size_t i = 0; i < N; ++i) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        plain[i] = s * 0x2545F4914F6CDD1DULL;
    }

    engine_a_encrypt_no_diff(ea, plain, cipher, N);
    engine_a_decrypt_no_diff(ea, cipher, dec, N);
    if (memcmp(plain, dec, sizeof(plain)) != 0) return false;

    engine_a_encrypt_fmix(ea, plain, cipher, N);
    engine_a_decrypt_fmix(ea, cipher, dec, N);
    if (memcmp(plain, dec, sizeof(plain)) != 0) return false;

    engine_b_encrypt_cbc(eb, 0, plain, cipher, N);
    engine_b_decrypt_cbc(eb, 0, cipher, dec, N);
    if (memcmp(plain, dec, sizeof(plain)) != 0) return false;

    engine_hybrid_encrypt(ea, 0xCAFEBABE12345678ULL, plain, cipher, N);
    engine_hybrid_decrypt(ea, 0xCAFEBABE12345678ULL, cipher, dec, N);
    if (memcmp(plain, dec, sizeof(plain)) != 0) return false;

    const char *msg = "oi muse, protocolo do tiozao encapsulado em TCP/IP";
    size_t len = strlen(msg);
    size_t padded = ((len + 7U) / 8U) * 8U;
    uint64_t mbuf[16] = {0}, cbuf[16] = {0}, dbuf[16] = {0};
    memcpy(mbuf, msg, len);
    engine_b_encrypt_cbc(eb, 0, mbuf, cbuf, padded / 8U);
    engine_b_decrypt_cbc(eb, 0, cbuf, dbuf, padded / 8U);
    if (memcmp(mbuf, dbuf, padded) != 0) return false;

    printf("[SELF-TEST] C11 Structs: sizeof(wire)=%zu (align=%zu), sizeof(ram)=%zu (align=%zu)\n",
           sizeof(q64p_wire_header_t), alignof(q64p_wire_header_t),
           sizeof(q64p_header_t), alignof(q64p_header_t));
    printf("[SELF-TEST] Optimized inverses (fmix64 1-op, xorshift29 2-op): PASS (10,000/10,000)\n");
    printf("[SELF-TEST] Engine A, Engine B & Hybrid round-trip (4,096 blocks): PASS\n");
    printf("[VECTOR-B]  first_block=0x%016" PRIx64 " last_block=0x%016" PRIx64 "\n",
           cbuf[0], cbuf[(padded / 8U) - 1U]);
    return true;
}

int main(int argc, char **argv) {
    bool quick_mode = (argc > 1 && strcmp(argv[1], "--quick") == 0);
    double target = quick_mode ? 64e6 : 512e6;

    double tsc_ghz = calibrate_tsc_ghz();
    printf("=========================================================================\n");
    printf("Q64P — C11 Bare-Metal Hardware Validation & Benchmark%s\n",
           quick_mode ? " (quick mode)" : "");
    if (HAS_RDTSC) {
        printf("Calibrated reference TSC: %.3f GHz (single core, C11 -O3)\n", tsc_ghz);
    } else {
        printf("Timer: CLOCK_MONOTONIC (non-x86_64 platform, C11 -O3)\n");
    }
    printf("=========================================================================\n");

    q64p_engine_a_t ea;
    q64p_engine_b_t eb;
    engine_b_init_demo_table(&eb);
    memcpy(ea.table, eb.table, sizeof(ea.table));
    ea.key = 0xA5A55A5AF0F00F0FULL;

    if (!run_self_tests(&ea, &eb)) {
        fprintf(stderr, "Self-tests FAILED!\n");
        return 1;
    }

    const struct {
        const char *label;
        size_t bytes;
    } tiers[] = {
        { "16 KiB (L1d hot)",   16ULL * 1024 },
        { "256 KiB (L2 hot)",   256ULL * 1024 },
        { "8 MiB (L3)",         8ULL * 1024 * 1024 },
        { "64 MiB (L3/DRAM)",   64ULL * 1024 * 1024 },
    };

    const struct {
        const char *name;
        bench_fn_t fn;
        const void *ctx;
    } benches[] = {
        { "Engine A (XOR+rot, no diff)  ENC", wrap_a_enc_nodiff, &ea },
        { "Engine A (XOR+rot, no diff)  DEC", wrap_a_dec_nodiff, &ea },
        { "Engine A (+fmix64 diffusion) ENC", wrap_a_enc_fmix,   &ea },
        { "Engine A (+fmix64, 1-op inv) DEC", wrap_a_dec_fmix,   &ea },
        { "Engine B (CBC-ARX, TCP demo) ENC", wrap_b_enc_cbc,    &eb },
        { "Engine B (CBC-ARX, 2-op inv) DEC", wrap_b_dec_cbc,    &eb },
        { "Hybrid (CBC + Table + fmix)  ENC", wrap_hybrid_enc,   &ea },
        { "Hybrid (CBC + Table + fmix)  DEC", wrap_hybrid_dec,   &ea },
    };

    size_t max_bytes = 64ULL * 1024 * 1024;
    uint64_t *in_buf = NULL, *out_buf = NULL;
    if (posix_memalign((void **)&in_buf, 64, max_bytes) != 0 ||
        posix_memalign((void **)&out_buf, 64, max_bytes) != 0) {
        fprintf(stderr, "Allocation failed\n");
        return 1;
    }
    for (size_t i = 0; i < max_bytes / 8; ++i) {
        in_buf[i] = i * 0x9E3779B97F4A7C15ULL ^ 0x5151515151515151ULL;
    }

    for (size_t t = 0; t < sizeof(tiers) / sizeof(tiers[0]); ++t) {
        printf("\n--- Buffer: %s ---\n", tiers[t].label);
        printf("%-36s | %9s | %9s | %10s | %9s\n",
               "Kernel", "GB/s", "cyc/byte", "cyc/8B-blk", "ns/block");
        printf("-------------------------------------+-----------+-----------+------------+----------\n");
        size_t nblocks = tiers[t].bytes / 8;
        for (size_t b = 0; b < sizeof(benches) / sizeof(benches[0]); ++b) {
            bench_result_t r = run_bench(benches[b].fn, benches[b].ctx,
                                         in_buf, out_buf, nblocks, target);
            printf("%-36s | %6.2f GB | %6.2f cpB | %7.2f cy | %6.2f ns\n",
                   benches[b].name, r.gb_s, r.cpb, r.cycles_per_block, r.ns_per_block);
        }
    }

    printf("\n--- Packet-Level Simulation (q64p_header_t 64B-aligned, 1400B payload) ---\n");
    enum { PKT_BLOCKS = 175 };
    q64p_header_t hdr = {0};
    hdr.wire.src_ip = 0x0A00000100000001ULL;
    hdr.wire.dst_ip = 0x0A00000200000002ULL;
    hdr.wire.port = 443;
    hdr.wire.payload_len = PKT_BLOCKS * 8;
    hdr.wire.framer = 0x5151000000000001ULL;
    const uint64_t secret_mask = 0xCAFEBABE1337C0DEULL;

    {
        enum { RING_N = 2048 };
        q64p_header_t *ring = NULL;
        if (posix_memalign((void **)&ring, 64, RING_N * sizeof(q64p_header_t)) != 0) {
            free(in_buf);
            free(out_buf);
            return 1;
        }
        const uint64_t banned_ip = 0x0A00009900000099ULL;
        for (size_t i = 0; i < RING_N; ++i) {
            ring[i] = hdr;
            ring[i].wire.src_ip = ((i & 3U) == 0U) ? banned_ip : (0x0A00000100000000ULL + i);
            ring[i].wire.guardian_ctrl_0 = (ring[i].wire.src_ip ^ secret_mask);
        }
        const uint64_t banned_masked = banned_ip ^ secret_mask;
        const size_t ROUNDS = quick_mode ? 2000 : 10000;
        size_t drops = 0;
        double t0 = now_sec();
        uint64_t c0 = rdtsc_begin();
        for (size_t r = 0; r < ROUNDS; ++r) {
            for (size_t i = 0; i < RING_N; ++i) {
                uint64_t ctrl = ring[i].wire.guardian_ctrl_0;
                drops += ((ctrl ^ banned_masked) == 0ULL);
            }
            __asm__ volatile("" : "+r"(ring) :: "memory");
        }
        uint64_t c1 = rdtsc_end();
        double t1 = now_sec();
        g_sink ^= drops;
        double total_pkts = (double)ROUNDS * (double)RING_N;
        printf("NIC/L2 Ring XOR Filter (2048 hdrs):  %7.2f Mpps | %5.2f cyc/pkt | %.2f ns/pkt (drops=%zu)\n",
               total_pkts / ((t1 - t0) * 1e6),
               HAS_RDTSC ? ((double)(c1 - c0) / total_pkts) : 0.0,
               ((t1 - t0) * 1e9) / total_pkts,
               drops);
        free(ring);
    }

    {
        uint64_t pkt_cipher[PKT_BLOCKS];
        uint64_t pkt_plain[PKT_BLOCKS];
        engine_hybrid_encrypt(&ea, hdr.wire.framer, in_buf, pkt_cipher, PKT_BLOCKS);
        hdr.wire.guardian_ctrl_1 = q64p_guardian_tag(&hdr.wire, pkt_cipher, PKT_BLOCKS, secret_mask);

        const size_t N_PKTS = quick_mode ? 50000 : 200000;
        size_t ok_cnt = 0;
        double t0 = now_sec();
        uint64_t c0 = rdtsc_begin();
        for (size_t p = 0; p < N_PKTS; ++p) {
            uint64_t tag = q64p_guardian_tag(&hdr.wire, pkt_cipher, PKT_BLOCKS, secret_mask);
            if (tag == hdr.wire.guardian_ctrl_1) {
                engine_hybrid_decrypt(&ea, hdr.wire.framer, pkt_cipher, pkt_plain, PKT_BLOCKS);
                ok_cnt++;
            }
            __asm__ volatile("" : : "r"(pkt_plain) : "memory");
        }
        uint64_t c1 = rdtsc_end();
        double t1 = now_sec();
        g_sink ^= pkt_plain[0] ^ ok_cnt;
        double total_bytes = (double)N_PKTS * (double)(PKT_BLOCKS * 8);
        printf("Full 1400B RX (Guardian+Hybrid Dec): %7.2f Mpps | %5.2f GB/s | %5.2f cpB | %.1f cyc/pkt\n",
               (double)N_PKTS / ((t1 - t0) * 1e6),
               (total_bytes / 1e9) / (t1 - t0),
               HAS_RDTSC ? ((double)(c1 - c0) / total_bytes) : 0.0,
               HAS_RDTSC ? ((double)(c1 - c0) / (double)N_PKTS) : 0.0);
    }

    free(in_buf);
    free(out_buf);
    return 0;
}
