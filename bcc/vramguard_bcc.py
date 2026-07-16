#!/usr/bin/env python3
"""
vramguard_bcc.py — BCC-based alternative to cmd/vramguard-agent.

Same telemetry (alloc/free events on libcuda.so's cuMemAlloc_v2 /
cuMemFree_v2), but uses BCC instead of libbpf+Go. BCC JIT-compiles the
embedded C below at runtime via an in-process clang, so the only build
step is installing BCC itself — no separate Makefile, no bpf2go, no Go
toolchain. Good for quick local testing; the Go agent in
cmd/vramguard-agent is the better fit for shipping a standalone binary
to a fleet of hosts (no BCC/clang dependency at runtime there).

Install (Ubuntu/Debian):
    sudo apt install bpfcc-tools python3-bpfcc

Run (needs root / CAP_BPF + CAP_SYS_ADMIN):
    sudo python3 bcc/vramguard_bcc.py --libcuda /usr/lib/x86_64-linux-gnu/libcuda.so.1 \\
        --out /tmp/vramguard/telemetry.jsonl
"""

import argparse
import ctypes as ct
import json
import os
import sys
import time

try:
    from bcc import BPF
except ImportError:
    print(
        "BCC is required: sudo apt install bpfcc-tools python3-bpfcc "
        "(or see https://github.com/iovisor/bcc/blob/master/INSTALL.md)",
        file=sys.stderr,
    )
    sys.exit(1)


# Same event layout/semantics as ebpf/vramguard.h — kept as an
# independent embedded copy here since BCC compiles this standalone
# (no shared header include across the two implementations).
BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>

#define VRAMGUARD_EVENT_ALLOC 0
#define VRAMGUARD_EVENT_FREE  1

struct vramguard_event_t {
    u8  kind;
    u64 timestamp_ns;
    u32 pid;
    u32 tid;
    u64 dev_ptr;
    u64 size;
    char comm[16];
};

struct pending_alloc_t {
    u64 dptr_out_addr;
    u64 bytesize;
};

BPF_PERF_OUTPUT(events);
BPF_HASH(pending_allocs, u64, struct pending_alloc_t);

static void fill_common(struct vramguard_event_t *e, u8 kind) {
    e->kind = kind;
    e->timestamp_ns = bpf_ktime_get_ns();
    u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->tid = (u32)pid_tgid;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

int handle_cu_mem_alloc_entry(struct pt_regs *ctx, u64 dptr_out_addr, u64 bytesize) {
    u64 key = bpf_get_current_pid_tgid();
    struct pending_alloc_t pending = {.dptr_out_addr = dptr_out_addr, .bytesize = bytesize};
    pending_allocs.update(&key, &pending);
    return 0;
}

int handle_cu_mem_alloc_ret(struct pt_regs *ctx) {
    u64 key = bpf_get_current_pid_tgid();
    struct pending_alloc_t *pending = pending_allocs.lookup(&key);
    if (!pending) return 0;

    long ret = PT_REGS_RC(ctx);
    if (ret != 0) { pending_allocs.delete(&key); return 0; }

    u64 dev_ptr = 0;
    if (bpf_probe_read_user(&dev_ptr, sizeof(dev_ptr), (void *)pending->dptr_out_addr) != 0) {
        pending_allocs.delete(&key);
        return 0;
    }

    struct vramguard_event_t e = {};
    fill_common(&e, VRAMGUARD_EVENT_ALLOC);
    e.dev_ptr = dev_ptr;
    e.size = pending->bytesize;
    events.perf_submit(ctx, &e, sizeof(e));

    pending_allocs.delete(&key);
    return 0;
}

int handle_cu_mem_free(struct pt_regs *ctx, u64 dev_ptr) {
    struct vramguard_event_t e = {};
    fill_common(&e, VRAMGUARD_EVENT_FREE);
    e.dev_ptr = dev_ptr;
    e.size = 0;
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
"""


class VramguardEvent(ct.Structure):
    _fields_ = [
        ("kind", ct.c_ubyte),
        ("timestamp_ns", ct.c_uint64),
        ("pid", ct.c_uint32),
        ("tid", ct.c_uint32),
        ("dev_ptr", ct.c_uint64),
        ("size", ct.c_uint64),
        ("comm", ct.c_char * 16),
    ]


def tenant_for_pid(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            data = f.read()
        for line in data.splitlines():
            last = line.rsplit("/", 1)[-1].strip()
            if len(last) >= 12:
                return last[:12]
    except OSError:
        pass
    return f"pid-{pid}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--libcuda", required=True, help="path to libcuda.so.1")
    parser.add_argument("--out", default="-", help="output JSONL path ('-' for stdout)")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("this must run as root (or with CAP_BPF + CAP_SYS_ADMIN)", file=sys.stderr)
        sys.exit(1)

    b = BPF(text=BPF_PROGRAM)
    b.attach_uprobe(name=args.libcuda, sym="cuMemAlloc_v2", fn_name="handle_cu_mem_alloc_entry")
    b.attach_uretprobe(name=args.libcuda, sym="cuMemAlloc_v2", fn_name="handle_cu_mem_alloc_ret")
    b.attach_uprobe(name=args.libcuda, sym="cuMemFree_v2", fn_name="handle_cu_mem_free")

    out = sys.stdout if args.out == "-" else open(args.out, "a")
    tenant_cache = {}

    def handle_event(cpu, data, size):
        ev = ct.cast(data, ct.POINTER(VramguardEvent)).contents
        tenant = tenant_cache.setdefault(ev.pid, tenant_for_pid(ev.pid))
        rec = {
            "kind": "alloc" if ev.kind == 0 else "free",
            "ts_ns": ev.timestamp_ns,
            "pid": ev.pid,
            "tid": ev.tid,
            "dev_ptr": hex(ev.dev_ptr),
            "size_bytes": ev.size,
            "comm": ev.comm.decode(errors="replace"),
            "tenant": tenant,
        }
        out.write(json.dumps(rec) + "\n")
        out.flush()

    b["events"].open_perf_buffer(handle_event)
    print(f"[vramguard_bcc] attached to {args.libcuda}, writing telemetry to {args.out}",
          file=sys.stderr)

    try:
        while True:
            b.perf_buffer_poll()
    except KeyboardInterrupt:
        pass
    finally:
        if out is not sys.stdout:
            out.close()


if __name__ == "__main__":
    main()
