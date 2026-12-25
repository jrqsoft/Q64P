# Q64P — Technical Validation & C11 Hardware Benchmark Report

Independent validation executed on the public files of [jrqsoft/Q64P](https://github.com/jrqsoft/Q64P) (`q64p_header.h`, `teste-protocolo-tiozao-difusao.py`, `protocolo-tiozao-demo-tcpip.py`).

## Environment & Cross-Language Parity
- **CPU:** Intel Xeon Platinum 8581C (`x86_64`, `RDTSCP` reference TSC calibrated at `2.100 GHz`)
- **Caches (per core):** L1d `48 KiB`, L2 `2 MiB`, L3 `260 MiB` (shared)
- **Toolchain:** `gcc 13.3.0 -O3 -std=c11 -Wall -Wextra -Werror -pedantic -march=native` · `Python 3.12.16`
- **Header `_Static_assert`s:** PASS (`sizeof(q64p_wire_header_t)=80`, `align=8`; `sizeof(q64p_header_t)=128`, `align=64`)
- **Bit-for-bit C11 <-> Python Parity (Engine B):** PASS (`first_block=0x96f7d60d58e041b2`, `last_block=0xc046eb78455993b6`)

## C11 Single-Core Benchmark Summary (`gcc -O3 -march=native`)

| Kernel | L1d (`16 KiB`) | L2 (`256 KiB`) | L3 (`8 MiB`) | L3/DRAM (`64 MiB`) |
| :--- | :---: | :---: | :---: | :---: |
| Engine A (XOR+rot, no diff) ENC | 14.66 GB/s (0.14 cpB) | 16.16 GB/s (0.13 cpB) | 10.97 GB/s | 4.78 GB/s (0.44 cpB) |
| Engine A (`+fmix64`) ENC | 7.10 GB/s (0.30 cpB) | 7.41 GB/s (0.28 cpB) | 6.15 GB/s | 3.73 GB/s (0.56 cpB) |
| Engine A (`+fmix64`, 1-op inv) DEC | 7.26 GB/s (0.29 cpB) | 8.13 GB/s (0.26 cpB) | 5.72 GB/s | 3.73 GB/s (0.56 cpB) |
| Engine B (CBC-ARX, TCP demo) ENC | 5.24 GB/s (0.40 cpB) | 5.31 GB/s (0.40 cpB) | 4.73 GB/s | 3.36 GB/s (0.63 cpB) |
| Engine B (CBC-ARX, 2-op inv) DEC | 10.02 GB/s (0.21 cpB) | 10.65 GB/s (0.20 cpB) | 8.89 GB/s | 4.34 GB/s (0.48 cpB) |
| Hybrid (CBC + Table + `fmix64`) ENC | 2.13 GB/s (0.99 cpB) | 1.87 GB/s (1.12 cpB) | 1.84 GB/s | 1.69 GB/s (1.24 cpB) |
| Hybrid (CBC + Table + `fmix64`) DEC | 7.82 GB/s (0.27 cpB) | 6.56 GB/s (0.32 cpB) | 5.98 GB/s | 3.67 GB/s (0.57 cpB) |

### Packet-Level Simulation (`q64p_header_t`, 64-byte aligned)
- **NIC/L2 Ring XOR Filter (2,048 headers = 256 KiB in L2):** `1,660.05 Mpps` (`1.26 cyc/pkt`, `0.60 ns/pkt`)
- **Full 1400B RX (Guardian 64-bit Tag + Hybrid CBC+`fmix64` Decrypt):** `2.27 Mpps` (`3.17 GB/s` / `~25.4 Gbps` on 1 core, `0.66 cpB`, `926.1 cyc/pkt`)

## Statistical & Cryptographic Validation (`q64p_stats.py`)
- **Full 64x64 SAC Matrix (32,000 trials/engine):**
  - Engine A (no diff): `1.00/64 (1.56%)`, `0/4096` pairs in `[0.45, 0.55]`
  - Engine A (`+fmix64`): `31.98/64 (49.97%)`, `3999/4096` pairs in `[0.45, 0.55]`
  - Engine B (ARX 1-round): `3.01/64 (4.71%)`, `26/4096` pairs in `[0.45, 0.55]`
- **Multi-Block Propagation (1-bit flip in Block 0 -> diffs in Blocks 0..7):**
  - Engine A (`fmix64`, no CBC): `[30, 0, 0, 0, 0, 0, 0, 0]`
  - Engine B (ARX-CBC): `[1, 5, 7, 5, 10, 11, 11, 14]`
  - Hybrid (CBC + Table + `fmix64`): `[35, 31, 29, 35, 33, 29, 26, 27]`
- **All-Zeros 128 KiB Uniformity:**
  - Engine A (`+fmix64`, no CBC): `H=7.77267`, `chi2=37056.0`, `128/16384` unique blocks
  - Hybrid (CBC + Table + `fmix64`): `H=7.99865`, `chi2=244.7`, `corr=+0.0036`, `16384/16384` unique blocks
- **Real JPEG Photo (108.9 KiB):**
  - Hybrid (CBC + Table + `fmix64`): `H=7.99864`, `chi2=210.7`, `corr=-0.0003`, `13938/13938` unique blocks

## How to Reproduce
```bash
make bench
make python
python3 q64p_stats.py
```
