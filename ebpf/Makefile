# Builds ebpf/vramguard.bpf.o for the Go agent (cmd/vramguard-agent) to load.
#
# Requires (Ubuntu/Debian):
#   sudo apt install clang llvm libbpf-dev linux-headers-$(uname -r) bpftool
#
# vmlinux.h is generated from the running kernel's BTF info — it must
# be regenerated on whatever machine you actually run the agent on if
# the kernel version differs meaningfully from your build machine
# (CO-RE relocations handle most drift automatically, but generating
# it fresh avoids surprises).

CLANG ?= clang
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

.PHONY: all clean vmlinux

all: vramguard.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

vramguard.bpf.o: vramguard.bpf.c vramguard.h vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I. \
		-c vramguard.bpf.c -o $@

clean:
	rm -f vramguard.bpf.o vmlinux.h
