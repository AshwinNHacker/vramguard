# vramguard

A multi-tenant GPU VRAM isolation toolkit: it detects and closes the
window where one tenant's freed GPU memory could still hold another
tenant's data before it's actually zeroed.

Two real, independent mechanisms, plus a live dashboard to watch them
work together:

- **Enforcement** (`preload/`) — an LD_PRELOAD interposer that
  synchronously zeroes a CUDA device buffer before it's freed.
- **Audit** (`ebpf/` + `cmd/vramguard-agent`, or `bcc/` as a lighter
  alternative) — an eBPF uprobe on libcuda.so's alloc/free calls,
  independent of the interposer, so a bypass (stripped `LD_PRELOAD`,
  a statically-linked binary, etc.) is still visible.
- **Dashboard** (`dashboard/`) — live terminal view. Runs a
  self-contained simulation out of the box (`--simulate`, no GPU/root
  needed), or tails the real JSONL telemetry the two components above
  produce.

Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) first — it explains
why there are two mechanisms, exactly what was and wasn't tested before
this was committed, and the known gaps to close before production use.

## Quick start (no GPU required)

```bash
python3 dashboard/vramguard_dashboard.py --simulate
```

## Real usage (requires an NVIDIA GPU + CUDA toolkit + root/CAP_BPF)

```bash
# 1. Build the eBPF object + agent
make -C ebpf
go mod tidy && go build -o vramguard-agent ./cmd/vramguard-agent

# 2. Build the scrubber
make -C preload

# 3. Start the audit agent (needs root)
sudo ./vramguard-agent --out /tmp/vramguard/telemetry.jsonl &

# 4. Run a test workload with enforcement active
LD_PRELOAD=./preload/libvramguard_scrubber.so \
VRAMGUARD_SCRUB_LOG=/tmp/vramguard/scrub.jsonl \
VRAMGUARD_TENANT=tenant-a \
python3 workload/cuda_workload.py --size-mb 256

# 5. Watch it happen live
python3 dashboard/vramguard_dashboard.py \
  --telemetry /tmp/vramguard/telemetry.jsonl \
  --scrub-log /tmp/vramguard/scrub.jsonl
```

## Project structure

```
vramguard/
├── ebpf/                    # C — eBPF program (audit, entry points only)
│   ├── vramguard.bpf.c
│   ├── vramguard.h
│   └── Makefile
├── cmd/vramguard-agent/     # Go — loads the eBPF program, streams JSONL
│   └── main.go
├── bcc/                     # Python+BCC — lighter alternative to the Go agent
│   └── vramguard_bcc.py
├── preload/                 # C — LD_PRELOAD scrubber (enforcement)
│   ├── vramguard_scrubber.c
│   └── Makefile
├── workload/                # Python (pycuda) — real GPU test harness
│   └── cuda_workload.py
├── dashboard/                # Python (stdlib) — live terminal dashboard
│   └── vramguard_dashboard.py
├── docs/ARCHITECTURE.md
├── Makefile
├── LICENSE
└── go.mod
```

## Requirements by component

| You want to... | You need |
|---|---|
| Just see the dashboard | Python 3.8+ (nothing else) |
| Build/run the eBPF agent | Linux, clang, llvm, libbpf-dev, kernel headers, bpftool, Go 1.21+ |
| Build/run the scrubber | Linux, gcc, CUDA toolkit, an NVIDIA GPU |
| Run the test workload | pycuda, an NVIDIA GPU |
| Use the BCC alternative | `bpfcc-tools` / `python3-bpfcc`, root |

`make check` runs everything that can be verified **without** a GPU or
root (Python syntax checks + a header-less compile/link check of the
scrubber) — that's what this was tested with before being committed;
see `docs/ARCHITECTURE.md` for exactly what that does and doesn't prove.

## License

MIT — see [LICENSE](LICENSE).
