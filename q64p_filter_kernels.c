#include "q64p_filter_compare.h"

#include <string.h>

static const uint64_t Q64P_BANNED = UINT64_C(0x0A00009900000099);
static const uint32_t IPV4_BANNED = UINT32_C(0x0A000099);
static const uint8_t IPV6_BANNED[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0x99
};

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

size_t q64p_scan_q64p(const q64p_header_t *headers,
                      size_t packet_count, size_t rounds) {
    size_t drops = 0;
    for (size_t round = 0; round < rounds; ++round) {
        for (size_t i = 0; i < packet_count; ++i) {
            drops += headers[i].wire.src_ip == Q64P_BANNED;
        }
    }
    return drops;
}

size_t q64p_scan_ipv4(const ipv4_header_t *headers,
                      size_t packet_count, size_t rounds) {
    size_t drops = 0;
    for (size_t round = 0; round < rounds; ++round) {
        for (size_t i = 0; i < packet_count; ++i) {
            const uint8_t *bytes = headers[i].bytes;
            drops += ((bytes[0] >> 4) == 4) &&
                     ((bytes[0] & 0x0f) >= 5) &&
                     (load_be32(bytes + 12) == IPV4_BANNED);
        }
    }
    return drops;
}

size_t q64p_scan_ipv6(const ipv6_header_t *headers,
                      size_t packet_count, size_t rounds) {
    size_t drops = 0;
    for (size_t round = 0; round < rounds; ++round) {
        for (size_t i = 0; i < packet_count; ++i) {
            const uint8_t *bytes = headers[i].bytes;
            drops += ((bytes[0] >> 4) == 6) &&
                     (memcmp(bytes + 8, IPV6_BANNED, sizeof(IPV6_BANNED)) == 0);
        }
    }
    return drops;
}
