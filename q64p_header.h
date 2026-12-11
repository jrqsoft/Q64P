/*
 * Q64P — Queiroz 64-bit Protocol
 * Caixa Preta dos Dados / JRQ Soft
 *
 * Copyright (c) 2026 Queiroz — JRQ Soft / Jornal da Área 51
 *
 * MIT License
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef Q64P_HEADER_H
#define Q64P_HEADER_H

#include <stdint.h>
#include <stdalign.h>

/*
 * Q64P header: 10 palavras de 64 bits = 80 bytes exatos no fio.
 *
 * src_geo e do usuario: 0 = privacidade / oculta.
 * first_hop_geo nao e do usuario: o primeiro roteador, o da
 * operadora, crava a geolocalizacao de entrada na posicao fixa,
 * sem mover o payload. O usuario esconde a casa dele, mas nao
 * esconde de onde o pacote entrou na rede.
 */
typedef struct {
    uint64_t src_ip;          /* Palavra 0: IP de 64 bits da origem */
    uint64_t src_geo;         /* Palavra 1: Geolocalizacao da origem (0 = privacidade / oculta) */
    uint64_t dst_geo;         /* Palavra 2: Geolocalizacao do destino */
    uint64_t dst_ip;          /* Palavra 3: IP de 64 bits do destino */
    uint64_t first_hop_geo;   /* Palavra 4: Primeiro roteador (operadora) crava aqui */
    uint64_t port;            /* Palavra 5: Porta de 64 bits (~18,4 quintilhoes de canais) */
    uint64_t payload_len;     /* Palavra 6: Comprimento (len) dos dados */
    uint64_t framer;          /* Palavra 7: Framer / sincronismo e enquadramento */
    uint64_t guardian_ctrl_0; /* Palavra 8: Controle do Guardiao 0 (roteamento / chave / XOR) */
    uint64_t guardian_ctrl_1; /* Palavra 9: Controle do Guardiao 1 (integridade / mascara / estado) */
} q64p_wire_header_t;         /* No fio: 80 bytes exatos */

_Static_assert(sizeof(q64p_wire_header_t) == 80,
               "Q64P wire header must be exactly 80 bytes");
_Static_assert(alignof(q64p_wire_header_t) == 8,
               "Q64P wire header alignment must be 8");

/*
 * Versao em RAM, alinhada em 64 para NIC / L2.
 * Atencao: sizeof desta struct e 128, nao 80. O alinhamento de 64
 * arredonda o tamanho para multiplo de 64, com 48 bytes de padding.
 * Nao mande esta struct direto no fio achando que sao 80 bytes.
 */
typedef struct __attribute__((aligned(64))) {
    q64p_wire_header_t wire;
} q64p_header_t;

_Static_assert(sizeof(q64p_header_t) == 128,
               "Q64P RAM header is 128 bytes due to 64-byte alignment");
_Static_assert(alignof(q64p_header_t) == 64,
               "Q64P RAM header alignment must be 64");

#endif /* Q64P_HEADER_H */
