CC ?= gcc
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Werror -pedantic
CFLAGS_NATIVE ?= $(CFLAGS) -march=native

.PHONY: all bench bench-quick bench-filter udp duplex python stats test clean

all: q64p_bench q64p_demo_udp q64p_fullduplex

q64p_bench: q64p_bench.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -o $@ q64p_bench.c

q64p_demo_udp: q64p_demo_udp.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ q64p_demo_udp.c

q64p_fullduplex: q64p_fullduplex.c q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -pthread -o $@ q64p_fullduplex.c

q64p_filter_compare: q64p_filter_compare.c q64p_filter_kernels.c q64p_filter_compare.h q64p_header.h
	$(CC) $(CFLAGS_NATIVE) -o $@ q64p_filter_compare.c q64p_filter_kernels.c

bench: q64p_bench
	./q64p_bench

bench-quick: q64p_bench
	./q64p_bench --quick

bench-filter: q64p_filter_compare
	./q64p_filter_compare

udp: q64p_demo_udp
	./q64p_demo_udp

duplex: q64p_fullduplex
	./q64p_fullduplex

python:
	python3 teste-protocolo-tiozao-difusao.py
	python3 protocolo-tiozao-demo-tcpip.py

stats:
	python3 tests/q64p_stats.py

test: bench-quick udp duplex python stats

clean:
	rm -f q64p_bench q64p_demo_udp q64p_fullduplex q64p_filter_compare
