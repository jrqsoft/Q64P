[English](README.md)

# Caixa Preta dos Dados — JRQ Soft

Simuladores públicos do protocolo do tiozão, Jornal da Área 51.

Ohio proibiu e a Amazon desistiu de US$ 5 bilhões. Texas desqualificou 18 projetos, 11.237 MW fora da fila da ERCOT, e a Rowan pausou a obra de US$ 4,2 bilhões em Temple. Não é falta de dinheiro. É falta de rede.

A ideia: 10 bytes de controle, cada empresa com a sua própria criptografia, sem padrão único, tabela girando de 64 bits, rodando encapsulado no TCP/IP de hoje ou sozinho.

## O que tem aqui

- `teste-protocolo-tiozao-difusao.py` — teste de avalanche e round-trip. Sem difusão: 1,00/64 bits. Com difusão: 31,93/64 bits (49,9%). Round-trip: 10.000 blocos, 100% OK.
- `relatorio-teste-protocolo-tiozao-difusao.txt` — números medidos.
- `protocolo-tiozao-demo-tcpip.py` — demo encapsulada em TCP localhost, header de 10 bytes, descarte de frame corrompido e de origem banida. 11/11 testes PASS.
- `protocolo-tiozao-demo-tcpip-readme-resultados.txt` — resultados da demo.
- `q64p_header.h` — header Q64P, 10 palavras de 64 bits, 80 bytes exatos no fio, licença MIT em cima.

## Como rodar

```bash
python3 teste-protocolo-tiozao-difusao.py
python3 protocolo-tiozao-demo-tcpip.py
```

## Aviso honesto

Isto é simulação e demonstração de conceito pública, em Python. Cifra não auditada. Não use para proteger dados reais. Não representa o motor em silício, e o detalhe secreto do motor não está neste repositório.

Medir, não inventar. Tá tudo cravado no silício. Metal, raiz.

— Queiroz Junior, tiozão do Jornal da Área 51 / DJ Juninho Q

https://github.com/jrqsoft
