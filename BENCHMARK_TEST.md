# Q64P benchmark results

This document keeps results from different test setups separate. Values in the
tables are not directly interchangeable: an L2 ring simulation, a localhost
kernel socket test, and a NIC-backed network test measure different paths.

## Full-duplex throughput shown in the supplied screenshots

The following values are transcribed from two screenshots supplied in the
conversation. Per the author's clarification, the benchmark ran on a physical
board, while the Q64P/IPv7 packet-edge path was simulated in an L2 full-duplex
model using two cores. The screenshots describe an 80-byte header and
encryption, compared with packet-at-a-time Linux TCP/IP. The original image
files are not currently present in this repository, so the screenshots are
not embedded here.

### 1,400-byte packets (Ethernet MTU workload)

| Path | TX | RX | Total | Relative to stated 40 GbE FD capacity |
|---|---:|---:|---:|---:|
| Linux kernel TCP/IP, packet-at-a-time | 0.32 GB/s | 0.28 GB/s | 0.56 GB/s (4.5 Gbps) | 5.6% |
| Q64P L2 full-duplex, 2 cores | 5.82 GB/s | 5.96 GB/s | 11.64 GB/s (93.2 Gbps) | 116.4% |

The screenshot states 46.6% of 100 GbE full-duplex capacity (25 GB/s) for Q64P.
It also describes the Linux result as 94% of that 40 GbE capacity left unused.

### 512-byte packets (telemetry / RPC workload)

| Path | TX | RX | Total | Relative to stated 40 GbE FD capacity |
|---|---:|---:|---:|---:|
| Linux kernel TCP/IP, packet-at-a-time | 0.13 GB/s | 0.11 GB/s | 0.23 GB/s (1.8 Gbps) | 2.3% |
| Q64P L2 full-duplex, 2 cores | 5.91 GB/s | 5.88 GB/s | 11.76 GB/s (94.1 Gbps) | 117.6% |

The screenshot reports Q64P throughput as 20.7x the Linux result for 1,400-byte
packets and 52.1x for 512-byte packets. These ratios are retained as reported;
the displayed rounded throughput values do not reproduce them exactly.

### Provenance and limits

- Source: user-supplied screenshots and the author's clarification that the
  host was a physical board; values transcribed, not independently rerun or
  verified from raw output in this repository.
- The Q64P/IPv7 packet-edge processing is simulated in an L2 model, not
  performed by a physical NIC running Q64P hardware offload. The stated
  percentages of 40/100 GbE capacity are capacity comparisons, not proof that
  a physical NIC sustained those line rates.
- The comparison uses different processing paths (Q64P L2 full-duplex versus
  Linux kernel TCP/IP packet-at-a-time); interpret it as a comparison of those
  stated setups, not an isolated protocol-header cost.
- The attached screenshots are not stored in this checkout. Add the original
  image files under `q64p/imagens/` and link them here if they should be
  versioned with the report.

## Q64P and IPv4/IPv6 filter benchmark run in this repository

`make bench-filter` compares header-only filtering over one million distinct
128-byte slots, with one source-address rule and 25% expected drops. In the
latest run recorded during this session, the seven-trial means were:

| Filter | Mean | Median |
|---|---:|---:|
| Q64P fixed source field | 6.22 ns/packet | 6.14 ns/packet |
| IPv4 version/IHL + source lookup | 12.54 ns/packet | 12.40 ns/packet |
| IPv6 version + 128-bit source lookup | 7.67 ns/packet | 6.19 ns/packet |

This is a synthetic, host-CPU header-filter microbenchmark. It does not measure
packet delivery to an application buffer, a complete TCP/IP stack, NIC DMA, or
energy use. Timings vary between runs.

## Q64P XDP-style filter versus kernel socket benchmark in this repository

The `make xdp-vs-tcpip` run recorded during this session reported:

| Path | Throughput | Time per packet | Reference cycles per packet |
|---|---:|---:|---:|
| Q64P optimized filter, simulated L2 ring | 482.58 Mpps | 2.07 ns | 5.38 |
| IPv6 + TCP filter, simulated L2 ring | 380.53 Mpps | 2.63 ns | 6.82 |
| IPv4 + TCP + checksum filter, simulated L2 ring | 241.93 Mpps | 4.13 ns | 10.73 |
| Linux TCP/IP stream over localhost sockets | 0.151 Mpps | 6,621 ns | 17,188 |
| Linux UDP/IPv4 over localhost sockets | 0.128 Mpps | 7,798 ns | 20,243 |

The L2 rows are a software ring simulation. The socket rows include localhost
kernel and syscall overhead and are a different end-to-end path; they are not a
like-for-like NIC comparison. No physical NIC or energy meter was used.

## Reproduction

From the repository root:

```sh
make bench-filter
make xdp-vs-tcpip
```

Record the machine, CPU affinity, compiler flags, workload, and raw output with
future results. Add results from other tools (for example, Ante Gravity or Muse)
as separate entries with their source and test conditions rather than combining
their numbers with these runs.
