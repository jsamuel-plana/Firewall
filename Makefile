
CLANG ?= clang
BPFTOOL ?= bpftool
CC ?= gcc

ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf)
LIBBPF_LIBS := $(shell pkg-config --libs libbpf)

BUILD := build

.PHONY: all clean

all: $(BUILD)/engine

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/vmlinux.h: | $(BUILD)
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BUILD)/engine.bpf.o: engine.bpf.c engine.h $(BUILD)/vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I$(BUILD) $(LIBBPF_CFLAGS) \
		-c engine.bpf.c -o $@

$(BUILD)/engine.skel.h: $(BUILD)/engine.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD)/engine: engine.c engine.h $(BUILD)/engine.skel.h
	$(CC) -g -O2 -I$(BUILD) $(LIBBPF_CFLAGS) \
		engine.c -o $@ $(LIBBPF_LIBS)

clean:
	rm -rf $(BUILD)

