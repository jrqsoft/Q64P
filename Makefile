CC ?= gcc
CLANG ?= clang
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Werror -pedantic
CFLAGS_NATIVE ?= $(CFLAGS) -march=native

HAVE_OPENSSL := $(shell pkg-config --exists openssl 2>/dev/null && echo 1 || echo 0)
ifeq ($(HAVE_OPENSSL),1)
  OPENSSL_CFLAGS := -DHAVE_OPENSSL $(shell pkg-config --cflags openssl)
  OPENSSL_LIBS := $(shell pkg-config --libs openssl)
endif

.PHONY: all bench bench-quick udp duplex xdp xdp-sim xdp-vs-tcpip large-payload saturation python stats test clean

all: q64p_bench q64p_demo_udp q64p_fullduplex q64p_xdp_sim bench_xdp_vs_tcpip bench_large_payload bench_40gbe_saturation

q64p_bench: q64p_bench.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -o $@ q64p_bench.c

q64p_demo_udp: q64p_demo_udp.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ q64p_demo_udp.c

q64p_fullduplex: q64p_fullduplex.c q64p_header.h q64p_cpu.h
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ q64p_fullduplex.c

q64p_xdp.o: q64p_xdp.c
	$(CLANG) -O2 -g -Wall -Wextra -target bpf -c q64p_xdp.c -o $@

q64p_xdp_sim: q64p_xdp_sim.c
	$(CC) $(CFLAGS_NATIVE) -o $@ q64p_xdp_sim.c

bench_xdp_vs_tcpip: bench_xdp_vs_tcpip.c
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ bench_xdp_vs_tcpip.c

bench_large_payload: bench_large_payload.c q64p_cpu.h
	$(CC) $(CFLAGS_NATIVE) -pthread $(OPENSSL_CFLAGS) -o $@ bench_large_payload.c $(OPENSSL_LIBS)

bench_40gbe_saturation: bench_40gbe_saturation.c q64p_cpu.h
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ bench_40gbe_saturation.c

bench: q64p_bench
	./q64p_bench

bench-quick: q64p_bench
	./q64p_bench --quick

udp: q64p_demo_udp
	./q64p_demo_udp

duplex: q64p_fullduplex
	./q64p_fullduplex

xdp: q64p_xdp.o

xdp-sim: q64p_xdp_sim
	./q64p_xdp_sim

xdp-vs-tcpip: bench_xdp_vs_tcpip
	./bench_xdp_vs_tcpip

large-payload: bench_large_payload
	./bench_large_payload

saturation: bench_40gbe_saturation
	./bench_40gbe_saturation

python:
	python3 teste-protocolo-tiozao-difusao.py
	python3 protocolo-tiozao-demo-tcpip.py

stats:
	python3 tests/q64p_stats.py

test: bench-quick udp duplex xdp-sim xdp-vs-tcpip large-payload saturation python stats

clean:
	rm -f q64p_bench q64p_demo_udp q64p_fullduplex q64p_xdp_sim bench_xdp_vs_tcpip bench_large_payload bench_40gbe_saturation q64p_xdp.o
