CC ?= gcc
CLANG ?= clang
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Werror -pedantic
CFLAGS_NATIVE ?= $(CFLAGS) -march=native

.PHONY: all bench bench-quick bench-filter udp realtime duplex xdp xdp-sim xdp-vs-tcpip python stats test clean

all: q64p_bench q64p_demo_udp q64p_fullduplex q64p_xdp_sim bench_xdp_vs_tcpip

q64p_bench: q64p_bench.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -o $@ q64p_bench.c

q64p_demo_udp: q64p_demo_udp.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ q64p_demo_udp.c

q64p_fullduplex: q64p_fullduplex.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ q64p_fullduplex.c

q64p_filter_compare: q64p_filter_compare.c q64p_filter_kernels.c q64p_filter_compare.h q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -o $@ q64p_filter_compare.c q64p_filter_kernels.c

q64p_xdp.o: q64p_xdp.c
	$(CLANG) -O2 -g -Wall -Wextra -target bpf -c q64p_xdp.c -o $@

q64p_xdp_sim: q64p_xdp_sim.c
	$(CC) $(CFLAGS_NATIVE) -o $@ q64p_xdp_sim.c

bench_xdp_vs_tcpip: bench_xdp_vs_tcpip.c
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ bench_xdp_vs_tcpip.c

bench: q64p_bench
	./q64p_bench

bench-quick: q64p_bench
	./q64p_bench --quick

bench-filter: q64p_filter_compare
	./q64p_filter_compare

udp: q64p_demo_udp
	./q64p_demo_udp

realtime: q64p_demo_udp
	@test -n "$(MESSAGE)" || { echo 'Usage: make realtime MESSAGE="text"'; exit 2; }
	./q64p_demo_udp --message "$(MESSAGE)"

duplex: q64p_fullduplex
	./q64p_fullduplex

xdp: q64p_xdp.o

xdp-sim: q64p_xdp_sim
	./q64p_xdp_sim

xdp-vs-tcpip: bench_xdp_vs_tcpip
	./bench_xdp_vs_tcpip

python:
	python3 teste-protocolo-tiozao-difusao.py
	python3 protocolo-tiozao-demo-tcpip.py

stats:
	python3 tests/q64p_stats.py

test: bench-quick udp duplex xdp-sim xdp-vs-tcpip python stats

clean:
	rm -f q64p_bench q64p_demo_udp q64p_fullduplex q64p_filter_compare q64p_xdp_sim bench_xdp_vs_tcpip q64p_xdp.o
