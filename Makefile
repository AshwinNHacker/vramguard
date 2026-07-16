# Top-level orchestration. Each component can also be built directly
# from its own directory — see the comments below and each
# subdirectory's own Makefile for the exact requirements.

.PHONY: all ebpf agent preload check clean

all: ebpf agent preload

# Requires: clang, llvm, libbpf-dev, linux headers, bpftool (real kernel)
ebpf:
	$(MAKE) -C ebpf

# Requires: Go 1.21+ (run `go mod tidy` once first to fetch cilium/ebpf)
agent:
	go build -o vramguard-agent ./cmd/vramguard-agent

# Requires: CUDA toolkit (for cuda.h / libcuda) — see preload/Makefile
preload:
	$(MAKE) -C preload

# Runs the parts that CAN be verified without a real GPU/kernel BPF
# support: Python syntax checks + the preload library's header-less
# compile/link check. This is what CI without GPU/root access should run.
check:
	python3 -m py_compile dashboard/vramguard_dashboard.py bcc/vramguard_bcc.py workload/cuda_workload.py
	$(MAKE) -C preload check
	@echo "OK: all checkable-without-hardware components passed"

clean:
	$(MAKE) -C ebpf clean
	$(MAKE) -C preload clean
	rm -f vramguard-agent
