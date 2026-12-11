[Português](README.pt-BR.md)

# Black Box of Data — JRQ Soft

Public simulators of the tiozão protocol, Area 51 News.

Ohio banned it and Amazon walked away from US$ 5 billion. Texas disqualified 18 projects, 11,237 MW out of the ERCOT queue, and Rowan paused the US$ 4.2 billion build in Temple. It's not a lack of money. It's a lack of grid.

The idea: 10 control bytes, each company with its own encryption, no single standard, a rotating 64-bit table, running encapsulated in today's TCP/IP or standalone.

## What's here

- `teste-protocolo-tiozao-difusao.py` — avalanche and round-trip test. Without diffusion: 1.00/64 bits. With diffusion: 31.93/64 bits (49.9%). Round-trip: 10,000 blocks, 100% OK.
- `relatorio-teste-protocolo-tiozao-difusao.txt` — measured numbers.
- `protocolo-tiozao-demo-tcpip.py` — demo encapsulated in localhost TCP, 10-byte header, corrupted frame and banned origin discarded. 11/11 tests PASS.
- `protocolo-tiozao-demo-tcpip-readme-resultados.txt` — demo results.
- `q64p_header.h` — Q64P header, 10 words of 64 bits, exactly 80 bytes on the wire, MIT license on top.

## How to run

```bash
python3 teste-protocolo-tiozao-difusao.py
python3 protocolo-tiozao-demo-tcpip.py
```

## Honest warning

This is a public simulation and proof of concept, in Python. Unaudited cipher. Do not use it to protect real data. It does not represent the silicon engine, and the secret engine detail is not in this repository.

Measure, don't invent. It's all nailed into silicon. Bare metal, roots.

— Queiroz Junior, tiozão of Area 51 News / DJ Juninho Q

https://github.com/jrqsoft
