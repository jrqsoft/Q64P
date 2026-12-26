Demo do protocolo do tiozao encapsulada em TCP/IP
==================================================

Arquivo: protocolo-tiozao-demo-tcpip.py
Como rodar: python3 protocolo-tiozao-demo-tcpip.py
Sem dependencias externas, so biblioteca padrao do Python 3.

O que a demo faz
----------------
- Header de controle de 10 bytes:
  origin_id (1), dest_id (1), src_port (1), dst_port (1),
  frame_len (2), guardian (2, placeholder; na demo guarda CRC16),
  platform_id (1, placeholder), version (1).
- Payload cifrado em blocos de 64 bits com tabela rotativa de
  128 posicoes: XOR com a tabela + rotacao de 13 bits + mistura,
  com difusao por encadeamento entre blocos.
- Frame enviado encapsulado num socket TCP comum em localhost
  (127.0.0.1, porta efemera).
- Receptor confere o tamanho esperado do frame (10 bytes de header
  + payload alinhado em blocos de 8) e a integridade via CRC16,
  descartando frame corrompido e frame de origem banida (generico,
  origin_id 99 no teste).
- Servidor responde 1 byte por frame: K = aceito, D = descartado.

Escopo: demonstracao de conceito publica, sem detalhe secreto.
Nao e o motor em silicio nem implementacao de producao. A cifra
desta demo nao foi auditada e nao deve ser usada para proteger
dados reais.

Resultados verificados (2026-12-11, execucao local)
---------------------------------------------------
Header: 10 bytes | Tabela: 128 x 64 bits
[PASS] round-trip texto
[PASS] round-trip binario 10240 bytes
[PASS] payload vazio
[PASS] frame corrompido descartado
[PASS] origem banida descartada
[PASS] throughput 200x1KiB concluido
[PASS] servidor decifrou texto identico
[PASS] servidor decifrou binario identico
[PASS] servidor decifrou vazio identico
[PASS] status corrompido registrado
[PASS] status banido registrado
RESULTADO: TODOS OS TESTES PASSARAM (11/11, exit 0, duas execucoes)

Throughput localhost (estimativa, nao e numero de rede real):
- Execucao 1: 2,90 MiB/s (200 frames de 1 KiB em 0,067 s)
- Execucao 2: 2,41 MiB/s (200 frames de 1 KiB em 0,081 s)
Inclui cifra/decifra em Python puro e um ACK por frame, entao o
gargalo medido aqui e o Python da demo, nao o TCP nem o desenho
do frame. Serve so como ordem de grandeza local.
