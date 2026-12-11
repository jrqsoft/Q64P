#!/usr/bin/env python3
"""
Demo do protocolo do tiozao encapsulada em TCP/IP (localhost).

Escopo desta demo (publico, sem detalhe secreto):
- Header de controle de 10 bytes.
- Payload cifrado com tabela rotativa de 64 bits (XOR + rotacao),
  com difusao por encadeamento entre blocos e mistura ARX simples.
- Transporte encapsulado num socket TCP comum (localhost).
- Receptor confere o tamanho esperado (sizeof do frame) e a
  integridade (CRC16 no campo guardian, como placeholder de demo),
  descartando frame corrompido ou de origem banida (generico).

Isto e uma demonstracao de conceito em Python, nao o motor em
silicio nem uma implementacao de producao.
"""

import socket
import struct
import threading
import time
import zlib

MASK64 = (1 << 64) - 1
HEADER = struct.Struct(">BBBBHHBB")  # 10 bytes, ver abaixo
assert HEADER.size == 10

# Header de 10 bytes:
#   origin_id   uint8   identificador generico de origem
#   dest_id     uint8   identificador generico de destino
#   src_port    uint8   porta logica de origem (placeholder de demo)
#   dst_port    uint8   porta logica de destino (placeholder de demo)
#   frame_len   uint16  tamanho do payload original, em bytes
#   guardian    uint16  placeholder guardian; nesta demo, CRC16 do payload
#   platform_id uint8   placeholder de plataforma
#   version     uint8   versao/flags do frame
VERSION = 1
PLATFORM_ID = 51
MAX_PAYLOAD = 65535
BANNED_ORIGINS = {99}  # generico, apenas para o teste de descarte

# Tabela rotativa de 64 bits (128 posicoes), gerada de forma
# deterministica so para a demo ser reproduzivel.
def _make_table():
    table = []
    x = 0x51F7A9C30D2E6841
    for _ in range(128):
        # xorshift64* simples para preencher a tabela da demo
        x ^= (x >> 12) & MASK64
        x ^= (x << 25) & MASK64
        x ^= (x >> 27) & MASK64
        x &= MASK64
        table.append((x * 0x2545F4914F6CDD1D) & MASK64)
    return table

TABLE = _make_table()
ADD_CONST = 0x9E3779B97F4A7C15

def rotl64(x, r):
    return ((x << r) | (x >> (64 - r))) & MASK64

def rotr64(x, r):
    return ((x >> r) | (x << (64 - r))) & MASK64

def _inv_xorshift_right(y, shift):
    x = y
    for _ in range(6):
        x = y ^ (x >> shift)
    return x & MASK64

def encrypt(payload: bytes) -> bytes:
    """Cifra em blocos de 64 bits: XOR tabela rotativa + rotacao + difusao."""
    padded_len = ((len(payload) + 7) // 8) * 8
    padded = payload + b"\x00" * (padded_len - len(payload))
    out = bytearray()
    prev = 0
    for i in range(0, padded_len, 8):
        block_index = i // 8
        plain = int.from_bytes(padded[i:i + 8], "little")
        x = plain ^ prev                      # difusao por encadeamento
        x ^= TABLE[block_index % len(TABLE)]  # tabela rotativa
        x = rotl64(x, 13)                     # rotacao
        x = (x + ADD_CONST) & MASK64          # mistura
        x ^= x >> 29                          # difusao dentro do bloco
        x &= MASK64
        out += x.to_bytes(8, "little")
        prev = x
    return bytes(out)

def decrypt(ciphertext: bytes, original_len: int) -> bytes:
    out = bytearray()
    prev = 0
    for i in range(0, len(ciphertext), 8):
        block_index = i // 8
        cipher = int.from_bytes(ciphertext[i:i + 8], "little")
        x = _inv_xorshift_right(cipher, 29)
        x = (x - ADD_CONST) & MASK64
        x = rotr64(x, 13)
        x ^= TABLE[block_index % len(TABLE)]
        x ^= prev
        out += (x & MASK64).to_bytes(8, "little")
        prev = cipher
    return bytes(out[:original_len])

def crc16(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFF

def build_frame(payload: bytes, origin_id=1, dest_id=2,
                src_port=10, dst_port=20) -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload maior que o campo frame_len de 16 bits")
    header = HEADER.pack(
        origin_id, dest_id, src_port, dst_port,
        len(payload), crc16(payload), PLATFORM_ID, VERSION,
    )
    return header + encrypt(payload)

def parse_and_verify(frame: bytes):
    """
    Retorna (status, payload).
    status: 'ok', 'discard_banned', 'discard_corrupt', 'discard_size'
    A conferencia de tamanho usa o sizeof esperado do frame:
    10 bytes de header + payload cifrado alinhado em blocos de 8.
    """
    if len(frame) < HEADER.size:
        return "discard_size", None
    (origin_id, _dest_id, _src, _dst,
     frame_len, guardian, _platform, version) = HEADER.unpack(frame[:HEADER.size])

    if origin_id in BANNED_ORIGINS:
        return "discard_banned", None
    if version != VERSION:
        return "discard_corrupt", None

    padded_len = ((frame_len + 7) // 8) * 8
    expected_size = HEADER.size + padded_len
    if len(frame) != expected_size:
        return "discard_size", None

    payload = decrypt(frame[HEADER.size:], frame_len)
    if crc16(payload) != guardian:
        return "discard_corrupt", None
    return "ok", payload

# --- Transporte encapsulado em TCP (localhost) -----------------------------

def _recv_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data

def serve_one_connection(conn, results):
    """Le frames ate o cliente fechar; responde 1 byte por frame."""
    try:
        while True:
            header = _recv_exact(conn, HEADER.size)
            if not header:
                break
            if len(header) < HEADER.size:
                results.append(("discard_size", None))
                conn.sendall(b"S")
                break
            frame_len = HEADER.unpack(header)[4]
            padded_len = ((frame_len + 7) // 8) * 8
            body = _recv_exact(conn, padded_len)
            status, payload = parse_and_verify(header + body)
            results.append((status, payload))
            conn.sendall(b"K" if status == "ok" else b"D")
    finally:
        conn.close()

def run_demo():
    results = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def accept_loop():
        conn, _addr = server.accept()
        serve_one_connection(conn, results)

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()

    tests = []

    with socket.create_connection(("127.0.0.1", port)) as client:
        def send(frame):
            client.sendall(frame)
            return client.recv(1)

        # 1) Round-trip de texto
        msg = "oi muse, protocolo do tiozao encapsulado em TCP/IP".encode("utf-8")
        ack = send(build_frame(msg))
        tests.append(("round-trip texto", ack == b"K"))

        # 2) Round-trip binario (todos os valores de byte, repetidos)
        blob = bytes(range(256)) * 40  # 10240 bytes
        ack = send(build_frame(blob))
        tests.append(("round-trip binario 10240 bytes", ack == b"K"))

        # 3) Payload vazio
        ack = send(build_frame(b""))
        tests.append(("payload vazio", ack == b"K"))

        # 4) Frame corrompido: inverte um byte do payload cifrado
        frame = bytearray(build_frame(b"frame que vai ser corrompido no caminho"))
        frame[-1] ^= 0xFF
        ack = send(bytes(frame))
        tests.append(("frame corrompido descartado", ack == b"D"))

        # 5) Origem banida (generico)
        ack = send(build_frame(b"nao deve passar", origin_id=99))
        tests.append(("origem banida descartada", ack == b"D"))

        # 6) Throughput localhost (estimativa): 200 frames de 1 KiB
        payload_1k = b"A" * 1024
        frame_1k = build_frame(payload_1k)
        n_frames = 200
        start = time.perf_counter()
        for _ in range(n_frames):
            client.sendall(frame_1k)
            client.recv(1)
        elapsed = time.perf_counter() - start
        total_bytes = n_frames * len(payload_1k)
        throughput_mib_s = (total_bytes / (1024 * 1024)) / elapsed if elapsed else 0
        tests.append(("throughput 200x1KiB concluido", elapsed > 0))

    thread.join(timeout=5)
    server.close()

    # Verificacao do conteudo recebido no servidor
    ok_payloads = [p for status, p in results if status == "ok"]
    tests.append(("servidor decifrou texto identico", ok_payloads[0] == msg))
    tests.append(("servidor decifrou binario identico", ok_payloads[1] == blob))
    tests.append(("servidor decifrou vazio identico", ok_payloads[2] == b""))
    statuses = [s for s, _p in results]
    tests.append(("status corrompido registrado", "discard_corrupt" in statuses))
    tests.append(("status banido registrado", "discard_banned" in statuses))

    print("Demo protocolo do tiozao encapsulada em TCP/IP (localhost)")
    print(f"Header: {HEADER.size} bytes | Tabela: {len(TABLE)} x 64 bits")
    for name, passed in tests:
        print(f"[{'PASS' if passed else 'FAIL'}] {name}")
    print(f"Throughput localhost (estimativa): {throughput_mib_s:.2f} MiB/s "
          f"({n_frames} frames de 1 KiB em {elapsed:.3f} s, "
          f"inclui cifra/decifra em Python e ACK por frame)")

    all_passed = all(passed for _name, passed in tests)
    print("RESULTADO:", "TODOS OS TESTES PASSARAM" if all_passed else "HOUVE FALHA")
    return 0 if all_passed else 1

if __name__ == "__main__":
    raise SystemExit(run_demo())
