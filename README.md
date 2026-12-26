# Q64P — Queiroz 64-bit Protocol (Black Box of Data)

**JRQ Soft — Bare-Metal 64-Bit Word-Aligned Networking Protocol & Public Simulators**

[![C11 & Python Validation CI](https://github.com/jrqsoft/Q64P/actions/workflows/ci.yml/badge.svg)](https://github.com/jrqsoft/Q64P/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Standard: C11](https://img.shields.io/badge/Standard-C11-brightgreen.svg)

> **[Ler em Português (`README.pt-BR.md`)](./README.pt-BR.md)**

---

## Why Q64P Exists: The Energy Problem

Ohio said no and Amazon walked away from US$ 5 billion. Texas disqualified 18 projects — 11,237 MW removed from the ERCOT queue — and Rowan paused its US$ 4.2 billion build in Temple. It is not a shortage of money. It is a shortage of power and network efficiency.

A significant share of server CPU cycles and watts today is spent not on useful application work, but on parsing legacy variable-length TCP/IP headers, syscalls, memory copies, and layered serialization.

**Q64P** explores a clean-slate, hardware-first packet design:
- **Fixed 80-byte wire header:** 10 × 64-bit (`uint64_t`) words — zero variable-length options, zero bitfield parsing branches.
- **64-byte cache-line aligned RAM representation (`q64p_header_t`):** designed to stay hot inside **L1/L2 cache** and NIC rings.
- **Early NIC/L2 XOR filtering (`guardian_ctrl_0` / `guardian_ctrl_1`):** drop banned origins and corrupted frames *before* touching payload decryption or waking higher software layers.
- **Carrier first-hop accountability with user privacy:** `src_geo` can be set to `0` by the user, while `first_hop_geo` sits at a fixed offset for the ingress router without moving the payload.
- **Runs encapsulated today (UDP/TCP) or bare-metal tomorrow.**

## Projection Note — Energy Efficiency at Scale

> **Projection not yet measured in production.** This estimate illustrates how small gains at the base of the technology stack could provide meaningful headroom when aggregated globally.

Taking **2030** as a baseline scenario (if current consumption and architecture continue without structural changes), broad adoption of **Q64P** — including at the network edge (“tower edge”) — with a modest efficiency gain of around **~2%**, aggregated across the installed base of computers worldwide, could **shift this projected electricity-grid pressure point to around 2033**.

* **Assumption:** the `2030 → 2033` result is a sensitivity analysis based on adding small optimizations (less protocol and edge overhead) and scaling them globally.
* **Caveat:** this is a hypothetical estimate that requires empirical validation under real workloads and depends on adoption rate, traffic profile, and the energy mix considered.

---

## Wire Header Layout (`q64p_header.h`)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1  (64-bit words)
+---------------------------------------------------------------+
| Word 0: src_ip           (64-bit source address)              |
| Word 1: src_geo          (source geo; 0 = privacy / hidden)   |
| Word 2: dst_geo          (destination geo)                    |
| Word 3: dst_ip           (64-bit destination address)         |
| Word 4: first_hop_geo    (stamped by first ingress router)    |
| Word 5: port             (64-bit logical channel)             |
| Word 6: payload_len      (payload byte length)                |
| Word 7: framer           (sync / per-frame IV / nonce)        |
| Word 8: guardian_ctrl_0  (routing / XOR origin filter)        |
| Word 9: guardian_ctrl_1  (integrity tag / mask / state)       |
+---------------------------------------------------------------+
  Wire size: 80 bytes exact (align 8) | RAM/NIC struct: 128 bytes (align 64)
```

---

## Measured Hardware Validation (C11 `-O3`, Single Core)

Benchmarked on **Intel Xeon Platinum 8581C** (`x86_64`, `RDTSCP` reference TSC calibrated at `2.100 GHz`, L1d `48 KiB`, L2 `2 MiB`, `gcc 13.3.0 -O3 -std=c11 -Wall -Wextra -Werror -pedantic -march=native`).

### Cache-Tier Throughput (Proving L1/L2 Residency)

| Public Engine (1 Core, C11) | L1d (`16 KiB`) | **L2 (`256 KiB`)** | L3 (`8 MiB`) | L3/DRAM (`64 MiB`) |
| :--- | :---: | :---: | :---: | :---: |
| **Engine A** (`+fmix64` ENC) | 7.10–8.56 GB/s | **7.41–8.27 GB/s** (`0.25–0.28 cpB`) | 6.15–6.38 GB/s | 3.73–4.74 GB/s |
| **Engine A** (`+fmix64`, 1-op inv DEC) | 7.26–9.12 GB/s | **8.13–8.71 GB/s** (`0.24–0.26 cpB`) | 5.72–6.63 GB/s | 3.73–3.79 GB/s |
| **Engine B** (CBC-ARX ENC) | 5.24–6.20 GB/s | **5.31–6.22 GB/s** (`0.34–0.40 cpB`) | 4.73–5.59 GB/s | 3.36–3.47 GB/s |
| **Engine B** (CBC-ARX, 2-op inv DEC) | 10.02–12.72 GB/s | **10.65–12.42 GB/s** (`0.17–0.20 cpB`) | 8.73–8.89 GB/s | 4.34–4.36 GB/s |
| **Hybrid** (CBC + Table + `fmix64` ENC) | 2.13–2.25 GB/s | **1.87–2.15 GB/s** (`0.98–1.12 cpB`) | 1.84–1.91 GB/s | 1.69–1.75 GB/s |
| **Hybrid** (CBC + Table + `fmix64` DEC) | 7.82–8.31 GB/s | **6.56–7.93 GB/s** (`0.26–0.32 cpB`) | 5.72–5.98 GB/s | 3.67–3.76 GB/s |

### Packet-Level, Full-Duplex Pinned-Core & Live Socket Results

- **2-Core Pinned Full-Duplex (`q64p_fullduplex.c`, TX Core 0 on L2 #0 + RX Core 2 on L2 #1, `256 KiB/core`):** **`16.32 GB/s` (`130.6 Gbps` aggregate!)** — **`2.03×` superlinear speedup** vs 1 core (`8.03 GB/s` / `64.2 Gbps`), enough to saturate a **100 GbE** link with just 2 pinned cores (`TX 65.3 Gbps + RX 67.1 Gbps`).
- **2-Core Full-Duplex 1400B MTU Packets (80B Header + 64-bit Guardian MAC + Hybrid CBC+`fmix64`):** **`3.16 GB/s` (`25.3 Gbps` aggregate)** (`RX 23.6 Gbps / 2.11 Mpps`, `TX 12.7 Gbps / 1.13 Mpps`, assuming NIC offload drops banned origins).
- **NIC/L2 Ring XOR Filter (`2,048` 64B-aligned headers = `256 KiB` in L2):** `~1,570–1,660 Mpps` (`1.26–1.34 cyc/pkt`, `~0.60 ns/pkt`).
- **Live C11 UDP Encapsulation (`q64p_demo_udp.c`, 80B wire header + Encrypt-then-MAC + ACK):** **8/8 PASS**, `39.94 MiB/s` (`29,915 pkt/s` synchronous stop-and-wait over localhost UDP).
- **C11 ↔ Python Bit-for-Bit Parity (Engine B):** **100% EXACT** (`0x96f7d60d58e041b2` / `0xc046eb78455993b6`).

### Statistical Validation (`tests/q64p_stats.py`)

- **Full 64×64 Strict Avalanche Criterion (`fmix64`):** `31.98 / 64 bits` (**`49.97%`**), `3,999 / 4,096` bit pairs inside `[0.45, 0.55]`.
- **Multi-Block Propagation (Hybrid CBC + `fmix64`, 1-bit flip in block 0 → blocks 0..7):** `[35, 31, 29, 35, 33, 29, 26, 27]` (~50% across every subsequent block).
- **Worst-Case All-Zeros (`128 KiB`, Hybrid):** Shannon Entropy `H = 7.99865`, $\chi^2 = 244.7$, serial correlation `+0.0036`, **`16,384 / 16,384` unique blocks (100%)**.

### Linux XDP / eBPF Filter ("IPv7") vs. TCP/IP (`q64p_xdp.c` & `bench_xdp_vs_tcpip.c`)

Compiled to real Linux eBPF bytecode (`clang -O2 -g -target bpf` with `.BTF` section, single `u16` EtherType load + single `u64` Guardian load, zero `bswap64`, zero atomic `LOCK` on `PERCPU_ARRAY`). Measured on identical **95-byte frames** (`75% PASS / 25% DROP`):

| Layer / Protocol | Measured Rate | Latency (`ns/pkt`) | Cycles (`cyc/pkt`) | Q64P XDP vs. |
| :--- | :---: | :---: | :---: | :---: |
| **Q64P XDP Optimized** *(L2 ring, 10.24M frames)* | **`397.65–477.95 Mpps`** | **`2.09–2.51 ns`** | **`4.39–5.28 cyc`** | `1.0×` |
| **IPv6 + TCP Filter** *(same L2 ring, no ext. headers)* | `324.59 Mpps` | `3.08 ns` | `6.47 cyc` | **`1.2×`** |
| **IPv4 + TCP + Checksum Filter** *(same L2 ring)* | `206.91 Mpps` | `4.83 ns` | `10.15 cyc` | **`1.9×`** |
| **Linux Kernel UDP/IPv4** *(real socket: `sk_buff` + `syscall`)* | `352k pkt/s` (`0.352 Mpps`) | `2,840 ns` | `5,963 cyc` | **`1,129×`** |
| **Linux Kernel TCP/IP stream** *(real socket + `TCP_NODELAY`)* | `219k pkt/s` (`0.219 Mpps`) | `4,566 ns` | `9,588 cyc` | **`1,816×`** |
| **Linux Kernel TCP/IP req-ACK** *(real socket RTT)* | `28k pkt/s` (`0.028 Mpps`) | `36,285 ns` | `76,198 cyc` | **`14,429×`** |

> *Honest note:* On a physical 25/100 GbE NIC running native XDP, DMA/NAPI driver overhead adds ~`30–50 ns/pkt`, placing real NIC single-core native XDP drop rates around `18–30 Mpps` — still **80×–140× faster** than traversing the Linux kernel TCP/IP stack (`0.219 Mpps`).

See [VALIDATION_REPORT.md](./VALIDATION_REPORT.md) for the complete technical audit.

---

## Repository Contents

| File | Purpose |
| :--- | :--- |
| `q64p_header.h` | Official C11 header (`q64p_wire_header_t` 80B + `q64p_header_t` 128B aligned) with `_Static_assert` checks |
| `q64p_xdp.c` | Optimized Linux eBPF/XDP filter (`EtherType 0x88B5`, version nibble `7`, 0 `LOCK` on `PERCPU_ARRAY`, `.BTF`) |
| `q64p_xdp_sim.c` | Real Ethernet frame functional test (7/7 PASS) & 10.24M-packet L2 XDP benchmark |
| `bench_xdp_vs_tcpip.c` | Head-to-head benchmark: Q64P XDP vs. IPv4/IPv6-TCP filters & real Linux kernel UDP/TCP sockets |
| `q64p_bench.c` | Bare-metal C11 hardware benchmark (`RDTSCP`, L1/L2/L3/DRAM tiers, L2 ring filter, 1400B packet RX) |
| `q64p_demo_udp.c` | Live C11 UDP encapsulation demo using the 80-byte wire header, per-frame `framer` IV, and Encrypt-then-MAC |
| `q64p_fullduplex.c` | Full-duplex pinned-core L2 benchmark (`pthread_setaffinity_np`, TX Core 0 + RX Core 2 on separate L2 caches) |
| `teste-protocolo-tiozao-difusao.py` | Python diffusion/avalanche simulator (`fmix64` with exact 1-op inverse) |
| `protocolo-tiozao-demo-tcpip.py` | Python localhost TCP/IP encapsulation demo (11/11 tests, exact 2-op inverse) |
| `tests/q64p_stats.py` | Automated 64×64 SAC matrix, entropy, $\chi^2$, correlation, and C11↔Python parity validator |
| `Makefile` | Build and run everything (`make test`, `make bench`, `make udp`, `make duplex`, `make xdp`, `make xdp-vs-tcpip`) |
| `VALIDATION_REPORT.md` | Full hardware benchmark and statistical validation report |

---

## Quick Start

```bash
# Run full C11 + UDP + Full-Duplex + XDP + Python + Statistical validation suite
make test

# Compile real Linux eBPF/XDP bytecode (q64p_xdp.o with .BTF)
make xdp

# Run Q64P XDP vs IPv4/IPv6-TCP & Linux Kernel TCP/IP benchmark
make xdp-vs-tcpip

# Run full-length C11 hardware benchmark (512 MB/tier across L1/L2/L3/DRAM)
make bench

# Run 2-core pinned full-duplex L2 benchmark (TX Core + RX Core)
make duplex

# Run live C11 UDP 80-byte wire header demo
make udp

# Test statistical randomness on any local file (e.g., an image)
python3 tests/q64p_stats.py path/to/photo.jpg
```

---

## Honest Scope Notice

This repository contains **public C11 and Python simulators and benchmarks** using an **unaudited public cipher** for architectural validation and performance measurement. **Do not use these public demo ciphers to protect sensitive production data.** The private silicon/engine design is intentionally not included in this public repository.

---

Measure, don't invent. Locked straight into silicon. Bare metal, roots.

— **Queiroz Júnior**, tiozão of Area 51 News / JRQ Soft / DJ Juninho Q — MIT License (`https://github.com/jrqsoft`)
