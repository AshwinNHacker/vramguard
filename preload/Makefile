# Builds libvramguard_scrubber.so, the LD_PRELOAD enforcement library.
#
# Real build (requires the CUDA toolkit installed, for cuda.h):
#   make
#
# Header-less syntax-check build (no CUDA toolkit required, but the
# resulting .so will NOT function against a real libcuda.so — it's
# only useful for confirming the C compiles cleanly, e.g. in CI on a
# machine with no GPU):
#   make check

CC ?= gcc
CFLAGS ?= -Wall -Wextra -fPIC -O2
CUDA_HOME ?= /usr/local/cuda

.PHONY: all check clean

all: libvramguard_scrubber.so

libvramguard_scrubber.so: vramguard_scrubber.c
	$(CC) -shared $(CFLAGS) -I$(CUDA_HOME)/include \
		-o $@ $< -ldl -L$(CUDA_HOME)/lib64 -lcuda

check:
	$(CC) -Wall -Wextra -fsyntax-only -DVRAMGUARD_NO_CUDA_H vramguard_scrubber.c
	$(CC) -shared -fPIC -Wall -Wextra -DVRAMGUARD_NO_CUDA_H \
		-o /tmp/libvramguard_scrubber_check.so vramguard_scrubber.c -ldl
	@echo "OK: syntax + link check passed (this build does NOT talk to a real GPU)"

clean:
	rm -f libvramguard_scrubber.so
