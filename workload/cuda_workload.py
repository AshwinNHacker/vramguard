#!/usr/bin/env python3
"""
cuda_workload.py — real GPU test harness for exercising vramguard end to end.

Allocates a block of actual CUDA device memory, writes a recognizable
"secret" pattern into it, waits briefly (so you can watch the agent's
telemetry and the scrubber's log line arrive), then frees it. Run
several instances concurrently, tagged with different VRAMGUARD_TENANT
values, to simulate multiple tenants sharing one GPU.

Requires: a real NVIDIA GPU + driver + CUDA toolkit, and pycuda
    (`pip install pycuda`).

This file does NOT read back another process's memory — it only
verifies its own allocation, which is all a legitimate correctness
test needs. Testing whether isolation actually holds against another
tenant is a separate, deliberately-scoped exercise (see
docs/ARCHITECTURE.md's "Verifying the scrub actually works" section)
and should only be done in a controlled test environment you own,
against a second block you also allocated — never against a real
neighboring tenant's memory.

Usage:
    LD_PRELOAD=./preload/libvramguard_scrubber.so \\
    VRAMGUARD_SCRUB_LOG=/tmp/vramguard/scrub.jsonl \\
    VRAMGUARD_TENANT=tenant-a \\
    python3 workload/cuda_workload.py --size-mb 256 --hold-seconds 2
"""

import argparse
import os
import sys
import time

try:
    import pycuda.autoinit  # noqa: F401  (initializes a CUDA context)
    import pycuda.driver as cuda
except ImportError:
    print(
        "pycuda is required for the real GPU workload: pip install pycuda\n"
        "(There is no way to meaningfully simulate this part — it needs a "
        "real GPU and driver to allocate real device memory.)",
        file=sys.stderr,
    )
    sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size-mb", type=int, default=256, help="allocation size in MB")
    parser.add_argument("--hold-seconds", type=float, default=2.0,
                         help="how long to hold the allocation before freeing it")
    parser.add_argument("--secret-tag", default="VRAMGUARD_TEST_SECRET",
                         help="recognizable byte pattern written into the buffer, "
                              "so a controlled post-mortem read can confirm it's gone")
    args = parser.parse_args()

    tenant = os.environ.get("VRAMGUARD_TENANT", "unlabeled-tenant")
    size_bytes = args.size_mb * 1024 * 1024

    print(f"[{tenant}] allocating {args.size_mb} MB of GPU memory (pid={os.getpid()})")
    dev_alloc = cuda.mem_alloc(size_bytes)

    pattern = (args.secret_tag.encode() + b"\x00" * 64)[:64]
    reps = size_bytes // len(pattern)
    payload = pattern * reps
    cuda.memcpy_htod(dev_alloc, payload)
    print(f"[{tenant}] wrote recognizable pattern into device buffer at "
          f"{hex(int(dev_alloc))}")

    print(f"[{tenant}] holding allocation for {args.hold_seconds:.1f}s "
          f"(watch the agent/dashboard now)...")
    time.sleep(args.hold_seconds)

    print(f"[{tenant}] freeing buffer at {hex(int(dev_alloc))}")
    dev_alloc.free()
    print(f"[{tenant}] done.")


if __name__ == "__main__":
    main()
