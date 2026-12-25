#!/usr/bin/env python3
"""
tests/q64p_stats.py — Statistical, Cryptographic & C11-Parity Validation Suite for Q64P

Validates the public Q64P simulators:
1. Bit-for-bit C11 <-> Python Engine B test vector parity.
2. Full 64x64 Strict Avalanche Criterion (SAC) matrix.
3. Multi-block propagation (1-bit flip in block 0 -> blocks 0..7).
4. Shannon entropy, byte Chi-Square uniformity, serial correlation, and block uniqueness.
5. Nonce/IV freshness check.

MIT License — Copyright (c) 2026 Queiroz / JRQ Soft
"""

import importlib.util
import math
import os
import random
import struct
import sys
from collections import Counter


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
mod_diff = load_module("q64p_diff", os.path.join(ROOT, "teste-protocolo-tiozao-difusao.py"))
mod_tcp = load_module("q64p_tcp", os.path.join(ROOT, "protocolo-tiozao-demo-tcpip.py"))


def shannon_entropy(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def chi_square_bytes(data: bytes) -> float:
    n = len(data)
    expected = n / 256.0
    counts = Counter(data)
    return sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(256))


def serial_correlation(data: bytes) -> float:
    n = len(data)
    if n < 2:
        return 0.0
    xs = data[:-1]
    ys = data[1:]
    mean_x = sum(xs) / (n - 1)
    mean_y = sum(ys) / (n - 1)
    num = sum((a - mean_x) * (b - mean_y) for a, b in zip(xs, ys))
    den_x = math.sqrt(sum((a - mean_x) ** 2 for a in xs))
    den_y = math.sqrt(sum((b - mean_y) ** 2 for b in ys))
    return num / (den_x * den_y) if (den_x * den_y) > 0 else 0.0


def block_uniqueness(data: bytes):
    nblocks = len(data) // 8
    blocks = [data[i * 8:(i + 1) * 8] for i in range(nblocks)]
    return len(set(blocks)), nblocks


def sac_matrix(enc_single_block, trials_per_bit=400, seed=1337):
    rng = random.Random(seed)
    probs = []
    mean_total_flips = []
    for in_bit in range(64):
        out_counts = [0] * 64
        mask = 1 << in_bit
        for _ in range(trials_per_bit):
            p = rng.getrandbits(64)
            idx = rng.randrange(128)
            c1 = enc_single_block(p, idx)
            c2 = enc_single_block(p ^ mask, idx)
            diff = c1 ^ c2
            mean_total_flips.append(diff.bit_count())
            d = diff
            while d:
                lsb = d & -d
                out_counts[lsb.bit_length() - 1] += 1
                d ^= lsb
        for c in out_counts:
            probs.append(c / trials_per_bit)

    within_band = sum(1 for p in probs if 0.45 <= p <= 0.55)
    return {
        "mean_bits": sum(mean_total_flips) / len(mean_total_flips),
        "mean_prob": sum(probs) / len(probs),
        "min_prob": min(probs),
        "max_prob": max(probs),
        "within_45_55": within_band,
        "total_pairs": len(probs),
    }


def engine_b_block(p, idx):
    x = p ^ mod_tcp.TABLE[idx % len(mod_tcp.TABLE)]
    x = mod_tcp.rotl64(x, 13)
    x = (x + mod_tcp.ADD_CONST) & mod_tcp.MASK64
    x ^= x >> 29
    return x & mod_tcp.MASK64


def encrypt_engine_a_bytes(data: bytes, with_diffusion: bool) -> bytes:
    padded_len = ((len(data) + 7) // 8) * 8
    padded = data + b"\x00" * (padded_len - len(data))
    blocks = [int.from_bytes(padded[i:i + 8], "little") for i in range(0, padded_len, 8)]
    enc = mod_diff.encrypt(blocks, with_diffusion)
    return b"".join(b.to_bytes(8, "little") for b in enc)


def encrypt_hybrid_cbc_fmix(data: bytes, iv: int = 0x51515151CAFEBABE) -> bytes:
    padded_len = ((len(data) + 7) // 8) * 8
    padded = data + b"\x00" * (padded_len - len(data))
    out = bytearray()
    prev = iv
    for i in range(0, padded_len, 8):
        blk_idx = i // 8
        p = int.from_bytes(padded[i:i + 8], "little")
        c = mod_diff.encrypt_block(p ^ prev, blk_idx, True)
        out += c.to_bytes(8, "little")
        prev = c
    return bytes(out)


def print_stream_metrics(label: str, raw: bytes, ct: bytes):
    ent_raw = shannon_entropy(raw)
    ent_ct = shannon_entropy(ct)
    chi = chi_square_bytes(ct)
    corr = serial_correlation(ct)
    uniq, total = block_uniqueness(ct)
    print(
        f"  {label:<34} | H={ent_ct:.5f} (raw {ent_raw:.3f}) "
        f"| chi2={chi:7.1f} | corr={corr:+.4f} | uniq={uniq}/{total}"
    )
    return ent_ct, chi, corr, uniq, total


def main():
    print("=========================================================================")
    print("Q64P — Statistical, Cryptographic & Cross-Language Validation Suite")
    print("=========================================================================")

    # 1. Exact C11 <-> Python parity check
    msg = "oi muse, protocolo do tiozao encapsulado em TCP/IP".encode("utf-8")
    ct_msg = mod_tcp.encrypt(msg)
    first_blk = int.from_bytes(ct_msg[:8], "little")
    last_blk = int.from_bytes(ct_msg[-8:], "little")
    expected_first = 0x96F7D60D58E041B2
    expected_last = 0xC046EB78455993B6
    parity_ok = (first_blk == expected_first and last_blk == expected_last)
    print(f"\n[1] C11 <-> Python Engine B Parity: {'PASS' if parity_ok else 'FAIL'}")
    print(f"    first_block=0x{first_blk:016x} last_block=0x{last_blk:016x}")
    assert parity_ok, "C11 <-> Python Engine B vector mismatch!"

    # 2. Full 64x64 SAC Matrix
    print("\n[2] Full 64x64 Strict Avalanche Criterion (SAC) Matrix (400 trials/bit = 25,600 trials):")
    sac_fmix = sac_matrix(lambda p, i: mod_diff.encrypt_block(p, i, True), trials_per_bit=400)
    for name, fn in [
        ("Engine A (XOR+rot, no diff)", lambda p, i: mod_diff.encrypt_block(p, i, False)),
        ("Engine A (+fmix64 diffusion)", lambda p, i: mod_diff.encrypt_block(p, i, True)),
        ("Engine B (ARX 1-round, TCP demo)", engine_b_block),
    ]:
        r = sac_fmix if "+fmix64" in name else sac_matrix(fn, trials_per_bit=400)
        print(
            f"  {name:<34} | avg={r['mean_bits']:5.2f}/64 ({r['mean_prob'] * 100:5.2f}%) "
            f"| pair_range=[{r['min_prob']:.3f}, {r['max_prob']:.3f}] "
            f"| in [0.45,0.55]={r['within_45_55']}/{r['total_pairs']}"
        )
    assert 0.49 <= sac_fmix["mean_prob"] <= 0.51, "fmix64 SAC out of target band!"

    # 3. Multi-block propagation
    print("\n[3] Multi-Block Propagation (1-bit flip in block 0 -> bit diffs in blocks 0..7):")
    p0 = b"\x00" * 64
    p1 = b"\x01" + b"\x00" * 63
    for label, fn in [
        ("Engine A (fmix64, no CBC)", lambda b: encrypt_engine_a_bytes(b, True)),
        ("Engine B (ARX-CBC, TCP demo)", mod_tcp.encrypt),
        ("Hybrid (CBC + Table + fmix64)", encrypt_hybrid_cbc_fmix),
    ]:
        c0 = fn(p0)
        c1 = fn(p1)
        diffs = [
            (int.from_bytes(c0[i:i + 8], "little") ^ int.from_bytes(c1[i:i + 8], "little")).bit_count()
            for i in range(0, 64, 8)
        ]
        print(f"  {label:<34} | block diffs: {diffs}")

    # 4. Statistical randomness on structured datasets (plus optional file path arg)
    datasets = [
        ("All-Zeros (128 KiB)", b"\x00" * (128 * 1024)),
        ("Sequential 64-bit Counter (128 KiB)", b"".join(struct.pack("<Q", i) for i in range(16384))),
    ]
    if len(sys.argv) > 1 and os.path.isfile(sys.argv[1]):
        with open(sys.argv[1], "rb") as f:
            raw_file = f.read()
        datasets.append((f"User File ({os.path.basename(sys.argv[1])}, {len(raw_file)/1024:.1f} KiB)", raw_file))

    for ds_name, raw in datasets:
        print(f"\n[4] Dataset: {ds_name}  (Ideal: H~8.000, chi2~255 +/- 55, corr~0.000)")
        print_stream_metrics("Engine A (XOR+rot, no diff)", raw, encrypt_engine_a_bytes(raw, False))
        print_stream_metrics("Engine A (+fmix64, no CBC)", raw, encrypt_engine_a_bytes(raw, True))
        print_stream_metrics("Engine B (ARX-CBC, TCP demo)", raw, mod_tcp.encrypt(raw))
        h, chi, _corr, uniq, total = print_stream_metrics(
            "Hybrid (CBC + Table + fmix64)", raw, encrypt_hybrid_cbc_fmix(raw)
        )
        assert h > 7.99 and chi < 400.0 and uniq == total, f"Hybrid failed stats on {ds_name}"

    # 5. Nonce/IV Freshness Check
    m = b"Q64P identical payload test 1234"
    distinct_iv = encrypt_hybrid_cbc_fmix(m, iv=1) != encrypt_hybrid_cbc_fmix(m, iv=2)
    assert distinct_iv
    print("\n[5] Nonce/IV Freshness Check (Hybrid per-frame IV): PASS")
    print("\nRESULT: ALL STATISTICAL & PARITY CHECKS PASSED")


if __name__ == "__main__":
    main()
