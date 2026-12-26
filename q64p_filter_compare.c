/*
 * Header-only early-drop microbenchmark.
 *
 * This compares one banned-source rule on same-sized Q64P, IPv4, and IPv6
 * header rings. It is not a TCP/IP stack benchmark and does not model a NIC.
 */

#define _POSIX_C_SOURCE 200809L

#include "q64p_filter_compare.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    PACKET_COUNT = 1000000,
    ROUNDS = 1,
    TRIALS = 7
};

static volatile size_t result_sink;
static const uint64_t Q64P_BANNED = UINT64_C(0x0A00009900000099);
static const uint32_t IPV4_BANNED = UINT32_C(0x0A000099);
static const uint8_t IPV6_BANNED[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0x99
};

static void store_be32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static double now_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

typedef size_t (*scan_fn_t)(const void *, size_t, size_t);

typedef struct {
    double mean_ns_per_packet;
    double median_ns_per_packet;
} timing_stats_t;

static timing_stats_t measure(scan_fn_t scan, const void *headers,
                              size_t expected_drops) {
    double samples[TRIALS];
    const double total_packets = (double)PACKET_COUNT * (double)ROUNDS;
    double sum = 0.0;

    for (size_t trial = 0; trial < TRIALS; ++trial) {
        double start = now_seconds();
        size_t drops = scan(headers, PACKET_COUNT, ROUNDS);
        double elapsed = now_seconds() - start;
        if (drops != expected_drops) {
            fprintf(stderr, "Drop-count mismatch: got %zu, expected %zu\n",
                    drops, expected_drops);
            exit(EXIT_FAILURE);
        }
        result_sink ^= drops;
        samples[trial] = elapsed * 1e9 / total_packets;
        sum += samples[trial];
    }

    for (size_t i = 0; i < TRIALS; ++i) {
        for (size_t j = i + 1; j < TRIALS; ++j) {
            if (samples[j] < samples[i]) {
                double temp = samples[i];
                samples[i] = samples[j];
                samples[j] = temp;
            }
        }
    }
    return (timing_stats_t) {
        .mean_ns_per_packet = sum / (double)TRIALS,
        .median_ns_per_packet = samples[TRIALS / 2]
    };
}

static size_t scan_q64p_adapter(const void *headers, size_t count, size_t rounds) {
    return q64p_scan_q64p((const q64p_header_t *)headers, count, rounds);
}

static size_t scan_ipv4_adapter(const void *headers, size_t count, size_t rounds) {
    return q64p_scan_ipv4((const ipv4_header_t *)headers, count, rounds);
}

static size_t scan_ipv6_adapter(const void *headers, size_t count, size_t rounds) {
    return q64p_scan_ipv6((const ipv6_header_t *)headers, count, rounds);
}

int main(void) {
    q64p_header_t *q64p = aligned_alloc(64, PACKET_COUNT * sizeof(*q64p));
    ipv4_header_t *ipv4 = aligned_alloc(64, PACKET_COUNT * sizeof(*ipv4));
    ipv6_header_t *ipv6 = aligned_alloc(64, PACKET_COUNT * sizeof(*ipv6));
    if (q64p == NULL || ipv4 == NULL || ipv6 == NULL) {
        perror("aligned_alloc");
        free(q64p);
        free(ipv4);
        free(ipv6);
        return EXIT_FAILURE;
    }
    memset(q64p, 0, PACKET_COUNT * sizeof(*q64p));
    memset(ipv4, 0, PACKET_COUNT * sizeof(*ipv4));
    memset(ipv6, 0, PACKET_COUNT * sizeof(*ipv6));

    for (size_t i = 0; i < PACKET_COUNT; ++i) {
        const int banned = (i % 4U) == 0U;
        q64p[i].wire.src_ip = banned ? Q64P_BANNED :
                              (UINT64_C(0x0A01000000000000) | i);

        ipv4[i].bytes[0] = 0x45;
        store_be32(ipv4[i].bytes + 12, banned ? IPV4_BANNED :
                   (UINT32_C(0x0A010000) | (uint32_t)i));

        ipv6[i].bytes[0] = 0x60;
        memcpy(ipv6[i].bytes + 8, IPV6_BANNED, sizeof(IPV6_BANNED));
        if (!banned) {
            store_be32(ipv6[i].bytes + 20, (uint32_t)i + 1U);
        }
    }

    const size_t expected_drops =
        ((size_t)PACKET_COUNT / 4U) * (size_t)ROUNDS;
    (void)q64p_scan_q64p(q64p, PACKET_COUNT, ROUNDS);
    (void)q64p_scan_ipv4(ipv4, PACKET_COUNT, ROUNDS);
    (void)q64p_scan_ipv6(ipv6, PACKET_COUNT, ROUNDS);

    timing_stats_t q64p_stats = measure(scan_q64p_adapter, q64p, expected_drops);
    timing_stats_t ipv4_stats = measure(scan_ipv4_adapter, ipv4, expected_drops);
    timing_stats_t ipv6_stats = measure(scan_ipv6_adapter, ipv6, expected_drops);

    printf("Header-only early-drop microbenchmark (C11 -O3, median of %d trials)\n",
           TRIALS);
    printf("Distinct headers/trial: %d; median of %d full scans; "
           "expected drops: %zu (25%%)\n",
           PACKET_COUNT, TRIALS, expected_drops);
    printf("Same one-rule policy; "
           "not repeated scans over a small sample\n");
    printf("Ring layout: same 128-byte slot per packet (Q64P RAM header size)\n");
    printf("Q64P fixed src_ip: mean %.2f, median %.2f ns/packet\n",
           q64p_stats.mean_ns_per_packet, q64p_stats.median_ns_per_packet);
    printf("IPv4 version/IHL + src lookup: mean %.2f, median %.2f ns/packet "
           "(%.2fx Q64P median)\n", ipv4_stats.mean_ns_per_packet,
           ipv4_stats.median_ns_per_packet,
           ipv4_stats.median_ns_per_packet / q64p_stats.median_ns_per_packet);
    printf("IPv6 version + 128-bit src lookup: mean %.2f, median %.2f ns/packet "
           "(%.2fx Q64P median)\n", ipv6_stats.mean_ns_per_packet,
           ipv6_stats.median_ns_per_packet,
           ipv6_stats.median_ns_per_packet / q64p_stats.median_ns_per_packet);
    printf("Note: host CPU header-filter simulation only; no NIC, DMA, routing table,\n"
           "      full TCP/IP stack, encryption, or energy measurement.\n");

    free(q64p);
    free(ipv4);
    free(ipv6);
    return EXIT_SUCCESS;
}
