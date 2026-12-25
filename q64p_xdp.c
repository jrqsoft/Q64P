/*
 * q64p_xdp_opt.c — Versão otimizada do filtro Q64P em XDP (Linux eBPF)
 *
 * Mantém 100% o mesmo formato de pacote no fio (Ethernet 0x88B5 + nibble 7 + 80B Q64P),
 * aplicando 3 otimizações validadas no bytecode eBPF:
 *  1. (*v)++ em vez de __sync_fetch_and_add no PERCPU_ARRAY (elimina prefixo LOCK).
 *  2. Remove packed desnecessário de ethhdr (6+6+2 = 14B já sem padding -> 1 load u16).
 *  3. Compilar com `-g` para emitir seção .BTF exigida pelo libbpf/iproute2 moderno.
 *
 * Compilar: clang -O2 -g -target bpf -c q64p_xdp_opt.c -o q64p_xdp_opt.o
 */

typedef unsigned char  __u8;
typedef unsigned short __u16;
typedef unsigned int   __u32;
typedef unsigned long long __u64;
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
struct xdp_md { __u32 data; __u32 data_end; __u32 data_meta;
                __u32 ingress_ifindex; __u32 rx_queue_index; __u32 egress_ifindex; };
enum xdp_action { XDP_ABORTED = 0, XDP_DROP, XDP_PASS, XDP_TX, XDP_REDIRECT };
struct ethhdr { unsigned char h_dest[6]; unsigned char h_source[6]; __u16 h_proto; };
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_be64_to_cpu(x) __builtin_bswap64(x)
#else
#define bpf_ntohs(x) (x)
#define bpf_be64_to_cpu(x) (x)
#endif
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define __always_inline inline __attribute__((always_inline))

#define ETH_P_Q64P   0x88B5
#define Q64P_VERSION 7
#define Q64P_WIRE    80

struct q64p_wire {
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
};

#define GUARDIAN_EXPECTED 0x5144365000000001ULL

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} q64p_stats SEC(".maps");

static __always_inline void bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&q64p_stats, &idx);
    if (v)
        (*v)++; /* PERCPU_ARRAY já é exclusivo desta CPU: zero LOCK! */
}

SEC("xdp")
int q64p_filter(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (bpf_ntohs(eth->h_proto) != ETH_P_Q64P) {
        bump(2);
        return XDP_PASS;
    }

    __u8 *p = (void *)(eth + 1);
    if ((void *)(p + 1 + Q64P_WIRE) > data_end) {
        bump(3);
        return XDP_DROP;
    }

    if ((p[0] >> 4) != Q64P_VERSION) {
        bump(3);
        return XDP_DROP;
    }

    struct q64p_wire *h = (void *)(p + 1);
    __u64 g = bpf_be64_to_cpu(h->guardian_ctrl_0);
    if ((g ^ GUARDIAN_EXPECTED) != 0) {
        bump(1);
        return XDP_DROP;
    }

    bump(0);
    return XDP_PASS;
}

char _license[] SEC("license") = "MIT";
