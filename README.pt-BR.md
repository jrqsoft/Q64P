# Q64P — Queiroz 64-bit Protocol (Caixa Preta dos Dados)

**JRQ Soft — Protocolo de Rede Bare-Metal Alinhado em 64 Bits & Simuladores Públicos**

[![C11 & Python Validation CI](https://github.com/jrqsoft/Q64P/actions/workflows/ci.yml/badge.svg)](https://github.com/jrqsoft/Q64P/actions/workflows/ci.yml)
![Licença: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Padrão: C11](https://img.shields.io/badge/Standard-C11-brightgreen.svg)

> **[Read in English (`README.md`)](./README.md)**

---

## Por que o Q64P Existe: O Problema da Energia Elétrica

Ohio proibiu e a Amazon desistiu de US$ 5 bilhões. Texas desqualificou 18 projetos, 11.237 MW fora da fila da ERCOT, e a Rowan pausou a obra de US$ 4,2 bilhões em Temple. Não é falta de dinheiro. É falta de rede e de eficiência energética.

Uma parcela enorme dos ciclos de CPU e dos watts gastos hoje vai embora só fazendo *parsing* de cabeçalhos legados de tamanho variável (TCP/IP), *syscalls*, cópias de memória e pilhas pesadas de serialização.

O **Q64P** propõe um redesenho direto para o silício:
- **Cabeçalho fixo de 80 bytes no fio:** 10 palavras de 64 bits (`uint64_t`) — zero campos de tamanho variável, zero árvores de desvio (*branching*) para ler o cabeçalho.
- **Estrutura em RAM alinhada em 64 bytes (`q64p_header_t`):** pensada para rodar cravada no **cache L1/L2** e nos anéis de placa de rede (NIC).
- **Descarte precoce por XOR na borda (`guardian_ctrl_0` / `guardian_ctrl_1`):** origens banidas e pacotes adulterados morrem antes mesmo de acordar a decifragem ou subir para a pilha do sistema operacional.
- **Privacidade do usuário + rastreabilidade do primeiro salto:** `src_geo` pode ir zerado (`0`) pelo usuário, enquanto `first_hop_geo` fica em posição fixa para o roteador de entrada da operadora sem mover o payload.
- **Roda encapsulado hoje (UDP/TCP) ou bare-metal amanhã.**

---

## Estrutura do Cabeçalho no Fio (`q64p_header.h`)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1  (palavras de 64 bits)
+---------------------------------------------------------------+
| Palavra 0: src_ip           (IP de 64 bits da origem)         |
| Palavra 1: src_geo          (geo origem; 0 = privacidade)     |
| Palavra 2: dst_geo          (geo destino)                     |
| Palavra 3: dst_ip           (IP de 64 bits do destino)        |
| Palavra 4: first_hop_geo    (cravado pelo primeiro roteador)  |
| Palavra 5: port             (canal lógico de 64 bits)         |
| Palavra 6: payload_len      (tamanho dos dados em bytes)      |
| Palavra 7: framer           (sincronismo / IV / nonce)        |
| Palavra 8: guardian_ctrl_0  (roteamento / filtro XOR origem)  |
| Palavra 9: guardian_ctrl_1  (tag de integridade / estado)     |
+---------------------------------------------------------------+
  No fio: 80 bytes exatos (align 8) | Em RAM/NIC: 128 bytes (align 64)
```

---

## Validação Real em Hardware (C11 `-O3`, 1 Núcleo)

Medições reais executadas em **Intel Xeon Platinum 8581C** (`x86_64`, `RDTSCP` com TSC de referência calibrado em `2,100 GHz`, L1d `48 KiB`, L2 `2 MiB`, `gcc 13.3.0 -O3 -std=c11 -Wall -Wextra -Werror -pedantic -march=native`).

### Throughput por Nível de Cache (Comprovação do Ganho em L1/L2)

| Motor Público (1 Núcleo, C11) | L1d (`16 KiB`) | **L2 (`256 KiB`)** | L3 (`8 MiB`) | L3/DRAM (`64 MiB`) |
| :--- | :---: | :---: | :---: | :---: |
| **Engine A** (`+fmix64` ENC) | 7,10–8,56 GB/s | **7,41–8,27 GB/s** (`0,25–0,28 cpB`) | 6,15–6,38 GB/s | 3,73–4,74 GB/s |
| **Engine A** (`+fmix64`, inv. 1-op DEC) | 7,26–9,12 GB/s | **8,13–8,71 GB/s** (`0,24–0,26 cpB`) | 5,72–6,63 GB/s | 3,73–3,79 GB/s |
| **Engine B** (CBC-ARX ENC) | 5,24–6,20 GB/s | **5,31–6,22 GB/s** (`0,34–0,40 cpB`) | 4,73–5,59 GB/s | 3,36–3,47 GB/s |
| **Engine B** (CBC-ARX, inv. 2-op DEC) | 10,02–12,72 GB/s | **10,65–12,42 GB/s** (`0,17–0,20 cpB`) | 8,73–8,89 GB/s | 4,34–4,36 GB/s |
| **Híbrido** (CBC + Tabela + `fmix64` ENC) | 2,13–2,25 GB/s | **1,87–2,15 GB/s** (`0,98–1,12 cpB`) | 1,84–1,91 GB/s | 1,69–1,75 GB/s |
| **Híbrido** (CBC + Tabela + `fmix64` DEC) | 7,82–8,31 GB/s | **6,56–7,93 GB/s** (`0,26–0,32 cpB`) | 5,72–5,98 GB/s | 3,67–3,76 GB/s |

### Resultados Full-Duplex (Cores Pinados no L2), Pacotes e Socket Real

- **2 Cores Pinados Full-Duplex (`q64p_fullduplex.c`, Core 0 TX no L2 #0 + Core 2 RX no L2 #1, `256 KiB/core`):** **`16,32 GB/s` (`130,6 Gbps` agregados!)** — **`2,03×` de ganho superlinear** sobre 1 núcleo (`8,03 GB/s` / `64,2 Gbps`), sobrando banda para saturar uma placa **100 GbE** com apenas 2 núcleos (`TX 65,3 Gbps + RX 67,1 Gbps`).
- **2 Cores Full-Duplex em Pacotes MTU 1400B (Header 80B + Tag Guardian 64-bit + Híbrido CBC+`fmix64`):** **`3,16 GB/s` (`25,3 Gbps` agregados)** (`RX 23,6 Gbps / 2,11 Mpps`, `TX 12,7 Gbps / 1,13 Mpps`, com descarte de IPs banidos na NIC).
- **Filtro XOR no anel L2 (`2.048` headers alinhados em 64B = `256 KiB` no L2):** `~1.570–1.660 Mpps` (`1,26–1,34 ciclos/pacote`, `~0,60 ns/pacote`).
- **Demo ao vivo em C11 sobre UDP (`q64p_demo_udp.c`, header de 80B + Encrypt-then-MAC + ACK):** **8/8 PASS**, `39,94 MiB/s` (`29.915 pacotes/s` síncronos com ACK em localhost).
- **Paridade bit a bit C11 ↔ Python (Engine B):** **100% EXATA** (`0x96f7d60d58e041b2` / `0xc046eb78455993b6`).

### Validação Estatística (`tests/q64p_stats.py`)

- **Matriz SAC 64×64 completa (`fmix64`):** `31,98 / 64 bits` (**`49,97%`**), `3.999 / 4.096` pares dentro de `[0,45 ; 0,55]`.
- **Propagação multibloco (Híbrido CBC + `fmix64`, 1 bit no bloco 0 → blocos 0..7):** `[35, 31, 29, 35, 33, 29, 26, 27]` (~50% em todos os blocos seguintes).
- **Pior caso — `128 KiB` só de zeros (Híbrido):** Entropia de Shannon `H = 7,99865`, $\chi^2 = 244{,}7$, correlação `+0,0036`, **`16.384 / 16.384` blocos únicos (100%)**.

### Filtro Linux XDP / eBPF ("IPv7") vs. TCP/IP (`q64p_xdp.c` & `bench_xdp_vs_tcpip.c`)

Compilado em bytecode eBPF real (`clang -O2 -g -target bpf` com seção `.BTF`, 1 único load `u16` pro EtherType + 1 único load `u64` pro Guardian, zero `bswap64` e zero `LOCK` atômico no `PERCPU_ARRAY`). Medido em **frames idênticos de 95 bytes** (`75% PASS / 25% DROP`):

| Camada / Protocolo | Taxa Real | `ns / pacote` | `ciclos / pacote` | Q64P XDP vs. |
| :--- | :---: | :---: | :---: | :---: |
| **Q64P XDP Otimizado** *(Anel L2, 10,24M frames)* | **`397,65–477,95 Mpps`** | **`2,09–2,51 ns`** | **`4,39–5,28 cyc`** | `1,0×` |
| **Filtro IPv6 + TCP** *(mesmo Anel L2, sem ext. headers)* | `324,59 Mpps` | `3,08 ns` | `6,47 cyc` | **`1,2×`** |
| **Filtro IPv4 + TCP + Checksum** *(mesmo Anel L2)* | `206,91 Mpps` | `4,83 ns` | `10,15 cyc` | **`1,9×`** |
| **Kernel Linux UDP/IPv4** *(socket real: `sk_buff` + `syscall`)* | `352k pkt/s` (`0,352 Mpps`) | `2.840 ns` | `5.963 cyc` | **`1.129×`** |
| **Kernel Linux TCP/IP stream** *(socket real + `TCP_NODELAY`)* | `219k pkt/s` (`0,219 Mpps`) | `4.566 ns` | `9.588 cyc` | **`1.816×`** |
| **Kernel Linux TCP/IP req-ACK** *(socket real RTT)* | `28k pkt/s` (`0,028 Mpps`) | `36.285 ns` | `76.198 cyc` | **`14.429×`** |

> *Nota honesta:* numa NIC física 25/100 GbE com XDP nativo no driver, o custo fixo de DMA/NAPI da placa adiciona ~`30–50 ns/pkt`, colocando o XDP nativo real em **`18–30 Mpps` por núcleo** — ainda assim **80× a 140× mais rápido** que atravessar a pilha TCP/IP do kernel Linux (`0,219 Mpps`).

### Payload Pequeno → Grande & TLS 1.3 Real (`bench_large_payload.c`)

Comparativo Full-Duplex (`TX + RX`) na mesma CPU **Intel Xeon Platinum 8581C**, colocando frente a frente **Kernel Linux TCP/IP (texto limpo)**, **Kernel Linux TCP/IP + OpenSSL 3.0.13 TLS 1.3 (`TLS_AES_256_GCM_SHA384`, pós-handshake)** e **Q64P 2-Core Full-Duplex no L2 (100% criptografado, 1 único cabeçalho de 80B por payload, fatias de 256 KiB no L2)**:

| Payload | TCP/IP (limpo) | **TCP/IP + TLS 1.3** | **Q64P 2-Core L2 (cripto)** | Q64P vs TCP | **Q64P vs TLS 1.3** | Cabeçalhos no fio físico (MTU 1500B) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`1.400 B` (MTU)** | `0,52 GB/s` | `0,46 GB/s` | **`11,62 GB/s`** | `22,33×` | **`25,42×`** | TCP: `54 B` (1×) vs Q64P: `80 B` |
| **`64 KiB`** | `7,79 GB/s` | `2,69 GB/s` | **`12,65 GB/s`** | `1,62×` | **`4,71×`** | TCP: `2.484 B` (46×) vs Q64P: `80 B` |
| **`256 KiB` (L2)** | `9,59 GB/s` | `2,92 GB/s` | **`12,52 GB/s`** | `1,30×` | **`4,29×`** | TCP: `9.828 B` (182×) vs Q64P: `80 B` |
| **`1 MiB`** | `15,50 GB/s` *(lo)* | `4,89 GB/s` | **`11,88 GB/s`** | `0,77×` *(limpo lo)* | **`2,43×`** | TCP: `39.204 B` (726×) vs Q64P: `80 B` |
| **`16 MiB`** | **`6,48 GB/s`** | **`2,65 GB/s`** | **`12,82 GB/s`** | **`1,98×`** | **`4,83×`** | TCP: **`626.562 B` (11.603×)** vs Q64P: `80 B` |

- **Por que o loopback limpo sobe em `1 MiB` e despenca em `16 MiB`:** o loopback (`lo`) do Linux usa MTU virtual de 64 KiB sem criptografia e sem placa física, virando `memcpy` puro na memória. Na hora que o TCP/IP liga **TLS 1.3 real** (`TLS_AES_256_GCM_SHA384`), ele cai para **`4,89 GB/s`** (`1 MiB`) e **`2,65 GB/s`** (`16 MiB`, estourando L2/L3). Já o Q64P em pipeline quente no L2 segura linha reta em **`~12,8 GB/s` (`4,83×` mais rápido que TLS 1.3 — criptografado × criptografado!)**.
- **Projeção real — Filme 4K de 2 horas (`25 Mbps` = `22,5 GB`):**
  - No cabo Ethernet MTU `1500 B`, o TCP/IP picota um único filme em **`15,56 milhões` de pacotes** = **`840 MB` só de cabeçalho na ida** (**`~1,26 GB`** contando os ACKs voltando). O Q64P em blocos de `16 MiB` usa **`1.341` cabeçalhos = `107,3 KB` no total** (**`~7.832×` menos overhead de cabeçalho no fio**).
  - Tempo de CPU medido em `16 MiB` por filme 4K: **TCP+TLS 1.3 = `8,48 s`** contra **Q64P (criptografado) = `1,75 s`** (**`~79%` menos tempo de silício**).
  - Na escala global de streaming (**`100 milhões` de streams 4K/dia**): **`~126 Petabytes/dia`** de cabeçalhos TCP/IP + ACKs repetidos contra **`10,7 TB/dia`** no Q64P.

### Saturação de Placa de Rede (`bench_40gbe_saturation.c`)

- **Pacotes de `512 B` (telemetria / RPC, Full-Duplex):** Linux TCP/IP `0,23 GB/s` (`2,3%` de 40 GbE FD) contra **Q64P 2-Core L2 `13,24 GB/s` (`106,0 Gbps`, `132,4%` de 40 GbE FD — `57,9×` mais vazão)**.
- **Pacotes de `1.400 B` (Ethernet MTU, Full-Duplex):** Linux TCP/IP `0,62 GB/s` (`6,2%` de 40 GbE FD) contra **Q64P 2-Core L2 `13,12 GB/s` (`105,0 Gbps`, `131,2%` de 40 GbE FD — `21,0×` mais vazão)** — projetando `~11,4` núcleos para bater o teto de barramento PCIe de `600 Gbps` (`75 GB/s`).

> **Regra de Sequestro de Cores (`q64p_cpu.h` — `N - 2` de cima para baixo):** nunca sequestramos `CPU 0` e `CPU 1` quando há `>= 4` núcleos lógicos (ex.: em uma CPU de 8 cores, o teto é `8 - 2 = 6` workers, alocados de `N-1` para baixo priorizando caches L2 distintos). Isso mantém as interrupções do sistema operacional, timers e compositor gráfico sem travamentos nem `push`/`pop` extras de troca de contexto — mesma regra recomendada para núcleos de GPU (`0` e `1` livres pro sistema/vídeo).

Confira o relatório completo em [VALIDATION_REPORT.md](./VALIDATION_REPORT.md).

---

## Como Rodar em 1 Comando

```bash
# Compila em C11 estrito e roda toda a suíte (bench, UDP, Full-Duplex, XDP, TLS 1.3, 40GbE, Python e SAC)
make test

# Roda o comparativo Payload Pequeno -> Grande (TCP/IP vs TCP+TLS 1.3 vs Q64P + projeção 4K)
make large-payload

# Roda o teste de saturação Full-Duplex 40 GbE / 100 GbE / 600 Gbps
make saturation

# Compila o bytecode eBPF/XDP real (q64p_xdp.o com .BTF)
make xdp

# Roda o comparativo Q64P XDP vs IPv4/IPv6-TCP & Kernel Linux TCP/IP
make xdp-vs-tcpip

# Roda o benchmark completo de hardware (512 MB por nível L1/L2/L3/DRAM)
make bench

# Roda a demo ao vivo em C11 sobre socket UDP (header de 80 bytes)
make udp

# Testa entropia e Chi-quadrado em qualquer arquivo local (ex.: uma foto)
python3 tests/q64p_stats.py caminho/para/foto.jpg
```

---

## Aviso Honesto de Escopo

Este repositório reúne **simuladores públicos e benchmarks em C11 e Python** usando uma **cifra pública não auditada** para validação arquitetural e medição de desempenho. **Não utilize estas cifras de demonstração para proteger dados reais em produção.** Os detalhes da engine privada/silício permanecem intencionalmente fora deste repositório público.

---

Medir, não inventar. Tá tudo cravado no silício. Metal, raiz.

— **Queiroz Júnior**, tiozão do Jornal da Área 51 / JRQ Soft / DJ Juninho Q — Licença MIT (`https://github.com/jrqsoft`)
