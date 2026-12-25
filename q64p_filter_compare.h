#ifndef Q64P_FILTER_COMPARE_H
#define Q64P_FILTER_COMPARE_H

#include "q64p_header.h"

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t bytes[128];
} ipv4_header_t;

typedef struct {
    uint8_t bytes[128];
} ipv6_header_t;

size_t q64p_scan_q64p(const q64p_header_t *headers,
                      size_t packet_count, size_t rounds);
size_t q64p_scan_ipv4(const ipv4_header_t *headers,
                      size_t packet_count, size_t rounds);
size_t q64p_scan_ipv6(const ipv6_header_t *headers,
                      size_t packet_count, size_t rounds);

#endif
