CLANG ?= clang
VMLINUX_H ?= ../target-xess/vmlinux.h
OUT := build

.PHONY: all bpf rust test clean
all: bpf rust

$(OUT):
	mkdir -p $@

$(OUT)/scx_lunar.bpf.o: bpf/scx_claw.bpf.c bpf/claw_types.h $(VMLINUX_H) | $(OUT)
	$(CLANG) -target bpf -D__TARGET_ARCH_x86 -O2 -g -Wall -Werror -Wno-missing-declarations -I bpf -I $(dir $(VMLINUX_H)) -I /usr/include -c $< -o $@

bpf: $(OUT)/scx_lunar.bpf.o

rust:
	cargo build --release --offline

test:
	cargo test --offline

clean:
	rm -rf $(OUT) target
