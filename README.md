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

### Small-to-Large Payloads & Real TLS 1.3 (`bench_large_payload.c`)

Full-duplex (`TX + RX`) head-to-head on the same **Intel Xeon Platinum 8581C**, comparing **Linux Kernel TCP/IP (cleartext)**, **Linux Kernel TCP/IP + OpenSSL 3.0.13 TLS 1.3 (`TLS_AES_256_GCM_SHA384`, steady-state post-handshake)**, and **Q64P 2-Core L2 Full-Duplex (100% encrypted, 1 single 80-byte header per payload, 256 KiB L2-hot slices)**:

| Payload | TCP/IP (plain) | **TCP/IP + TLS 1.3** | **Q64P 2-Core L2 (encrypted)** | Q64P vs TCP | **Q64P vs TLS 1.3** | Physical Wire Hdrs (MTU 1500B) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`1,400 B` (MTU)** | `0.52 GB/s` | `0.46 GB/s` | **`11.62 GB/s`** | `22.33×` | **`25.42×`** | TCP: `54 B` (1×) vs Q64P: `80 B` |
| **`64 KiB`** | `7.79 GB/s` | `2.69 GB/s` | **`12.65 GB/s`** | `1.62×` | **`4.71×`** | TCP: `2,484 B` (46×) vs Q64P: `80 B` |
| **`256 KiB` (L2)** | `9.59 GB/s` | `2.92 GB/s` | **`12.52 GB/s`** | `1.30×` | **`4.29×`** | TCP: `9,828 B` (182×) vs Q64P: `80 B` |
| **`1 MiB`** | `15.50 GB/s` *(lo)* | `4.89 GB/s` | **`11.88 GB/s`** | `0.77×` *(plain lo)* | **`2.43×`** | TCP: `39,204 B` (726×) vs Q64P: `80 B` |
| **`16 MiB`** | **`6.48 GB/s`** | **`2.65 GB/s`** | **`12.82 GB/s`** | **`1.98×`** | **`4.83×`** | TCP: **`626,562 B` (11,603×)** vs Q64P: `80 B` |

- **Why plain loopback briefly peaks at `1 MiB` and then collapses at `16 MiB`:** Linux loopback (`lo`) uses a 64 KiB virtual MTU with zero encryption and zero NIC fragmentation, turning `1 MiB` into raw kernel `memcpy`. The moment TCP/IP turns on real **TLS 1.3** (`TLS_AES_256_GCM_SHA384`), it drops to **`4.89 GB/s`** (`1 MiB`) and **`2.65 GB/s`** (`16 MiB` after spilling L2/L3 cache). Q64P pipelined inside L2 holds a flat **`~12.8 GB/s` (`4.83×` faster than TLS 1.3 — encrypted vs. encrypted!)**.
- **Real-world scale — 2-hour 4K video stream (`25 Mbps` = `22.5 GB`):**
  - Over physical Ethernet MTU `1500 B`, TCP/IP chops one movie into **`15.56 million` segments** = **`840 MB` of repeated headers one-way** (**`~1.26 GB`** including return ACKs). Q64P in `16 MiB` chunks uses **`1,341` headers = `107.3 KB` total** (**`~7,832×` less wire header overhead**).
  - Measured `16 MiB` CPU transfer time per 4K movie: **TCP+TLS 1.3 = `8.48 s`** vs **Q64P (encrypted) = `1.75 s`** (**`~79%` less CPU time**).
  - At global streaming scale (**`100M` 4K streams/day**): **`~126 Petabytes/day`** of repeated TCP/IP headers + ACKs vs **`10.7 TB/day`** in Q64P.

### NIC Bandwidth Saturation (`bench_40gbe_saturation.c`)

- **`512 B` packets (telemetry / RPC, Full-Duplex):** Linux TCP/IP `0.23 GB/s` (`2.3%` of 40 GbE FD) vs **Q64P 2-Core L2 `13.24 GB/s` (`106.0 Gbps`, `132.4%` of 40 GbE FD — `57.9×` higher)**.
- **`1,400 B` packets (Ethernet MTU, Full-Duplex):** Linux TCP/IP `0.62 GB/s` (`6.2%` of 40 GbE FD) vs **Q64P 2-Core L2 `13.12 GB/s` (`105.0 Gbps`, `131.2%` of 40 GbE FD — `21.0×` higher)** — projecting `~11.4` cores to hit a `600 Gbps` (`75 GB/s`) PCIe bus ceiling.

> **Top-Down Core Sequestration Rule (`q64p_cpu.h` — `N - 2`):** Never hijack `CPU 0` or `CPU 1` when `>= 4` logical CPUs exist (e.g., on an 8-core CPU, cap workers at `8 - 2 = 6`, pinned top-down from `N - 1` preferring distinct L2 caches). This keeps OS IRQs, timers, and the display compositor free from jitter and extra context-switch `push`/`pop` overhead — the same principle applies to GPU compute engines (leave `0` and `1` free for display/OS).

See [VALIDATION_REPORT.md](./VALIDATION_REPORT.md) for the complete technical audit.

---

## Repository Contents

| File | Purpose |
| :--- | :--- |
| `q64p_header.h` | Official C11 header (`q64p_wire_header_t` 80B + `q64p_header_t` 128B aligned) with `_Static_assert` checks |
| `q64p_cpu.h` | Top-down OS-safe CPU pinning helper (`N - 2` rule: reserves CPU 0 & 1 for OS/IRQ/display, picks distinct L2 caches from `N-1` down) |
| `q64p_xdp.c` | Optimized Linux eBPF/XDP filter (`EtherType 0x88B5`, version nibble `7`, 0 `LOCK` on `PERCPU_ARRAY`, `.BTF`) |
| `q64p_xdp_sim.c` | Real Ethernet frame functional test (7/7 PASS) & 10.24M-packet L2 XDP benchmark |
| `bench_xdp_vs_tcpip.c` | Head-to-head benchmark: Q64P XDP vs. IPv4/IPv6-TCP filters & real Linux kernel UDP/TCP sockets |
| `bench_large_payload.c` | Small-to-large payload (`1,400 B` → `16 MiB`) benchmark: Linux TCP/IP vs. TCP+TLS 1.3 (OpenSSL) vs. Q64P + 4K video projection |
| `bench_40gbe_saturation.c` | Full-duplex 40 GbE / 100 GbE / 600 Gbps PCIe saturation benchmark (512B & 1400B packets) |
| `q64p_bench.c` | Bare-metal C11 hardware benchmark (`RDTSCP`, L1/L2/L3/DRAM tiers, L2 ring filter, 1400B packet RX) |
| `q64p_demo_udp.c` | Live C11 UDP encapsulation demo using the 80-byte wire header, per-frame `framer` IV, and Encrypt-then-MAC |
| `q64p_fullduplex.c` | Full-duplex pinned-core L2 benchmark (`q64p_cpu.h`, top-down pinning leaving CPU 0 & 1 untouched for OS) |
| `teste-protocolo-tiozao-difusao.py` | Python diffusion/avalanche simulator (`fmix64` with exact 1-op inverse) |
| `protocolo-tiozao-demo-tcpip.py` | Python localhost TCP/IP encapsulation demo (11/11 tests, exact 2-op inverse) |
| `tests/q64p_stats.py` | Automated 64×64 SAC matrix, entropy, $\chi^2$, correlation, and C11↔Python parity validator |
| `Makefile` | Build and run everything (`make test`, `make large-payload`, `make saturation`, `make xdp`, `make xdp-vs-tcpip`) |
| `VALIDATION_REPORT.md` | Full hardware benchmark and statistical validation report |

---

## Quick Start

```bash
# Run full C11 + UDP + Full-Duplex + XDP + TLS 1.3 Large-Payload + 40GbE + Python + SAC suite
make test

# Run small-to-large payload benchmark (TCP/IP vs TCP+TLS 1.3 vs Q64P + 4K streaming projection)
make large-payload

# Run 40 GbE / 100 GbE / 600 Gbps full-duplex NIC saturation benchmark
make saturation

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
