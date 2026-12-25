#!/usr/bin/env python3
"""
Teste de simulacao do protocolo do tiozao (caixa preta dos dados)
- Tabela 128 entradas x 64 bits (1 KiB), passo 3 (gcd(3,128)=1, visita tudo)
- Antes: XOR com tabela + rotacao
- Depois: XOR + rotacao + difusao (fmix64, bijetiva, invertivel em 1-op por passo)
Mede: round-trip, avalanche (1 bit no plain -> bits no cipher), throughput Python.
Para medicao real em hardware (ciclos/byte e GB/s), rode `make bench` (q64p_bench.c).
Simulacao publica (cifra nao auditada; nao contem detalhes privados da engine).
"""
import math
import random
import statistics
import time

MASK = (1 << 64) - 1
rng = random.Random(51)  # semente fixa, reproduzivel

TABLE = [rng.getrandbits(64) for _ in range(128)]
KEY = rng.getrandbits(64)


def rotl(x, r):
    r &= 63
    return ((x << r) | (x >> (64 - r))) & MASK if r else x & MASK


def rotr(x, r):
    r &= 63
    return ((x >> r) | (x << (64 - r))) & MASK if r else x & MASK


# --- difusao fmix64 e inversa exata ---
C1 = 0xff51afd7ed558ccd
C2 = 0xc4ceb9fe1a85ec53
C1_INV = pow(C1, -1, 1 << 64)
C2_INV = pow(C2, -1, 1 << 64)


def diffuse(x):
    x ^= x >> 33
    x = (x * C1) & MASK
    x ^= x >> 33
    x = (x * C2) & MASK
    x ^= x >> 33
    return x & MASK


def undiffuse(x):
    # Como 33 > 32 (metade de 64 bits), (x ^= x >> 33) e inversa exata de si mesma em 1 operacao.
    x ^= x >> 33
    x = (x * C2_INV) & MASK
    x ^= x >> 33
    x = (x * C1_INV) & MASK
    x ^= x >> 33
    return x & MASK


def idx_and_rot(i):
    idx = (i * 3) % 128
    r = (TABLE[idx] ^ KEY) & 63
    return idx, r


def encrypt_block(p, i, with_diffusion):
    idx, r = idx_and_rot(i)
    x = rotl(p ^ TABLE[idx], r)
    return diffuse(x) if with_diffusion else x


def decrypt_block(c, i, with_diffusion):
    idx, r = idx_and_rot(i)
    x = undiffuse(c) if with_diffusion else c
    return rotr(x, r) ^ TABLE[idx]


def encrypt(data_blocks, with_diffusion):
    return [encrypt_block(p, i, with_diffusion) for i, p in enumerate(data_blocks)]


def decrypt(blocks, with_diffusion):
    return [decrypt_block(c, i, with_diffusion) for i, c in enumerate(blocks)]


def avalanche(with_diffusion, trials=4000):
    changes = []
    for _ in range(trials):
        p = rng.getrandbits(64)
        bit = rng.randrange(64)
        i = rng.randrange(128)
        c1 = encrypt_block(p, i, with_diffusion)
        c2 = encrypt_block(p ^ (1 << bit), i, with_diffusion)
        changes.append((c1 ^ c2).bit_count())
    return {
        "trials": trials,
        "mean_bits": statistics.mean(changes),
        "mean_pct": statistics.mean(changes) / 64 * 100,
        "min": min(changes),
        "max": max(changes),
        "stdev": statistics.pstdev(changes),
    }


def main():
    print("TESTE PROTOCOLO TIOZAO - SIMULACAO COM DIFUSAO")
    print(f"Tabela: 128 x 64 bits = {128 * 8} bytes = 1 KiB, passo 3, gcd(3,128)={math.gcd(3, 128)}")
    for label, diff in [("antes (sem difusao)", False), ("depois (com difusao)", True)]:
        blocks = [rng.getrandbits(64) for _ in range(10000)]
        ok = decrypt(encrypt(blocks, diff), diff) == blocks
        print(f"Round-trip {label}: 10000 blocos, {'OK 100%' if ok else 'FALHOU'}")
        if not ok:
            raise SystemExit(1)
    for label, diff in [("antes (sem difusao)", False), ("depois (com difusao)", True)]:
        a = avalanche(diff)
        print(
            f"Avalanche {label}: media {a['mean_bits']:.2f}/64 bits ({a['mean_pct']:.1f}%), "
            f"min {a['min']}, max {a['max']}, desvio {a['stdev']:.2f}, n={a['trials']}"
        )
    blocks = [rng.getrandbits(64) for _ in range(131072)]  # 1 MiB
    for label, diff in [("sem difusao", False), ("com difusao", True)]:
        t0 = time.perf_counter()
        encrypt(blocks, diff)
        dt = time.perf_counter() - t0
        print(
            f"Throughput Python {label}: 1 MiB em {dt:.3f} s = {1 / dt:.2f} MiB/s, "
            f"{dt / len(blocks) * 1e9:.0f} ns/bloco"
        )
    print("Para benchmark real em C11 (RDTSCP, L1/L2/L3/DRAM), execute: make bench")


if __name__ == "__main__":
    main()
