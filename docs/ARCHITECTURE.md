# Architecture

## Components and what's real

| Component | Language | What it does | Needs to run for real |
|---|---|---|---|
| `ebpf/vramguard.bpf.c` | C (eBPF/CO-RE) | uprobes on `cuMemAlloc_v2`/`cuMemFree_v2` in libcuda.so; publishes alloc/free events to a ring buffer | clang, libbpf-dev, kernel headers, bpftool, a real kernel with BTF |
| `cmd/vramguard-agent` | Go | loads the eBPF object, attaches it to a running `libcuda.so`, decodes ring buffer events, resolves a tenant label per PID via cgroup, writes JSONL telemetry | Go 1.21+, CAP_BPF/CAP_SYS_ADMIN, a real GPU + libcuda.so present |
| `bcc/vramguard_bcc.py` | Python + embedded C (BCC) | same telemetry as the Go agent, but JIT-compiled at runtime via BCC — simpler to try locally, heavier runtime dependency | BCC (`bpfcc-tools`), root, real GPU |
| `preload/vramguard_scrubber.c` | C (LD_PRELOAD) | actually zeroes a GPU buffer (`cuMemsetD8_v2`) *before* freeing it, by interposing on `cuMemFree_v2` | CUDA toolkit, a real GPU, and the target process launched with `LD_PRELOAD` set |
| `workload/cuda_workload.py` | Python (pycuda) | allocates real GPU memory, writes a recognizable pattern, holds, frees — a controlled test tenant | pycuda, a real GPU |
| `dashboard/vramguard_dashboard.py` | Python (stdlib only) | live terminal view; `--simulate` runs a self-contained in-process simulation, or tails real JSONL from the agent + scrubber | nothing extra for `--simulate`; real mode just needs the JSONL files the other components produce |

**Nothing in this repo was executed against a real GPU by the assistant that
wrote it** — the sandbox this was built in has no GPU, no CUDA toolkit,
no clang/libbpf, and no Go toolchain. What *was* verified here:

- `preload/vramguard_scrubber.c` compiles, links, and correctly exports
  the interposed `cuMemFree_v2` symbol (checked with `gcc` + `nm -D`,
  using a header-less fallback path — see `make check` in `preload/`).
- All Python files (`dashboard/`, `bcc/`, `workload/`) pass a syntax
  check (`python3 -m py_compile`).
- The dashboard's `--simulate` mode and its real-data-tailing mode were
  both run end-to-end with synthetic JSONL input standing in for the
  agent/scrubber, confirming the merge logic (alloc → free →
  scrub → evict) behaves correctly.

The eBPF C, the Go agent, and the BCC script were written carefully
against publicly documented APIs (the CUDA Driver API's function
signatures are public in NVIDIA's `cuda.h`; the libbpf/BCC uprobe and
ring-buffer patterns follow the standard, widely-documented
entry/return-correlation idiom used in most eBPF tracing tutorials) —
but **you should build and test them yourself on real hardware** before
relying on them. See each subdirectory's own comments for exact build
commands and what to check.

## Why two separate mechanisms (eBPF *and* LD_PRELOAD)?

This is a deliberate defense-in-depth split, not redundancy:

- **`preload/vramguard_scrubber.c` is the enforcement.** It's the only
  component that can actually touch GPU memory contents (eBPF programs
  cannot read/write VRAM — only code running in a CUDA context can).
  It only protects processes that were launched with
  `LD_PRELOAD=libvramguard_scrubber.so` set.

- **`ebpf/` + `cmd/vramguard-agent` (or `bcc/vramguard_bcc.py`) is the
  audit.** It observes the *real* `libcuda.so` entry point at the
  kernel level, independent of whether any given process has the
  preload library loaded. If a process frees GPU memory *without* a
  matching scrub-log entry appearing first, that's a signal the
  enforcement was bypassed (statically linked binary, stripped
  `LD_PRELOAD`, a misconfigured container, etc.) — something the
  preload library alone can never detect, because it can't see
  processes it isn't loaded into.

The dashboard visualizes both streams together so that gap — a free
event with no corresponding successful scrub — is visible immediately
instead of being a silent blind spot.

## Verifying the scrub actually works

A meaningful correctness test allocates a buffer, writes a recognizable
pattern into it (see `workload/cuda_workload.py`'s `--secret-tag`),
frees it under the scrubber, then — in a **separate, controlled test
you run yourself, on hardware you own** — allocates a *new* buffer of
similar size and checks whether the old pattern is still present. This
repo does not automate that second half, because "read back memory you
don't own to see if it leaked" is exactly the technique a real attacker
would use, and it only makes sense as a validation step against your
own two test buffers, in a test environment you control — never against
a real neighboring tenant.

## Known gaps / things to harden before production use

- `cuMemAlloc_v2`/`cuMemFree_v2` are the driver-API entry points used
  by essentially all CUDA allocators today, but a determined adversary
  could still allocate device memory through some other path
  (e.g. `cuMemCreate`/virtual memory management APIs, or a custom
  allocator that batches large arenas and sub-allocates without ever
  calling `cuMemFree_v2` on the sub-blocks). A production system should
  enumerate and hook every allocation path actually in use, not just
  these two.
- The Go agent's tenant resolution via `/proc/<pid>/cgroup` is a
  heuristic — a real multi-tenant platform should use its own
  authoritative tenant/container identity source instead.
- The ring buffer drops events under sustained overload rather than
  blocking the caller (by design, to avoid adding latency to the
  monitored process) — size it generously for your workload and alert
  on drop counts.
