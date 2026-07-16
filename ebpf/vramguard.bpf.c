// SPDX-License-Identifier: MIT
/*
 * vramguard.bpf.c — eBPF telemetry probe for GPU memory alloc/free calls.
 *
 * Attaches uprobes/uretprobes to libcuda.so's CUDA Driver API:
 *   - cuMemAlloc_v2(CUdeviceptr *dptr, size_t bytesize)   [entry + return]
 *   - cuMemFree_v2(CUdeviceptr dptr)                       [entry]
 *
 * These are the two calls every CUDA allocator (PyTorch, TensorFlow,
 * pycuda, raw CUDA C) eventually goes through — higher-level runtime
 * API calls (cudaMalloc/cudaFree) are themselves implemented on top
 * of the driver API on every CUDA build we've checked.
 *
 * IMPORTANT — what this program does and does not do:
 *   - It only OBSERVES calls and timing. eBPF programs cannot read or
 *     write GPU/VRAM contents — only the CUDA runtime, running in the
 *     userspace process itself, can do that. Actual memory
 *     sanitization is performed by preload/vramguard_scrubber.c, a
 *     separate LD_PRELOAD interposer, not by this file.
 *   - It never reads another tenant's data. It reads userspace
 *     *pointers and sizes*, not GPU buffer contents, and only for
 *     processes the operator running this agent already has
 *     CAP_BPF/CAP_SYS_ADMIN visibility into (i.e. this is host-level
 *     observability, the same trust boundary as any other host
 *     monitoring agent).
 *
 * Build: requires clang, libbpf-dev, kernel headers, and bpftool to
 * generate vmlinux.h. See ../Makefile.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "vramguard.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Ring buffer shared with userspace. 256 KB is plenty for bursty
 * alloc/free traffic; raise VRAMGUARD_RINGBUF_BYTES at build time if
 * you expect much higher event rates (must stay a power of two). */
#ifndef VRAMGUARD_RINGBUF_BYTES
#define VRAMGUARD_RINGBUF_BYTES (256 * 1024)
#endif

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, VRAMGUARD_RINGBUF_BYTES);
} events SEC(".maps");

/* Correlates cuMemAlloc_v2's entry with its return, per calling thread. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);                    /* pid_tgid */
	__type(value, struct pending_alloc);
} pending_allocs SEC(".maps");

static __always_inline void fill_common(struct vramguard_event *e, __u8 kind)
{
	e->kind = kind;
	e->timestamp_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->tid = (__u32)bpf_get_current_pid_tgid();
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

/* entry: cuMemAlloc_v2(CUdeviceptr *dptr, size_t bytesize) */
SEC("uprobe/cuMemAlloc_v2")
int BPF_KPROBE(handle_cu_mem_alloc_entry, __u64 dptr_out_addr, __u64 bytesize)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct pending_alloc pending = {
		.dptr_out_addr = dptr_out_addr,
		.bytesize = bytesize,
	};

	bpf_map_update_elem(&pending_allocs, &key, &pending, BPF_ANY);
	return 0;
}

/* return: cuMemAlloc_v2 has now written the real device pointer into
 * the out-param address we captured at entry. */
SEC("uretprobe/cuMemAlloc_v2")
int BPF_KRETPROBE(handle_cu_mem_alloc_ret, long ret)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct pending_alloc *pending;
	struct vramguard_event *e;
	__u64 dev_ptr = 0;

	pending = bpf_map_lookup_elem(&pending_allocs, &key);
	if (!pending)
		return 0; /* no matching entry probe seen — drop */

	/* CUDA_SUCCESS == 0. Anything else means the allocation failed
	 * and no valid pointer was written; don't report a phantom
	 * allocation. */
	if (ret != 0) {
		bpf_map_delete_elem(&pending_allocs, &key);
		return 0;
	}

	if (bpf_probe_read_user(&dev_ptr, sizeof(dev_ptr),
				 (void *)pending->dptr_out_addr)) {
		bpf_map_delete_elem(&pending_allocs, &key);
		return 0;
	}

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bpf_map_delete_elem(&pending_allocs, &key);
		return 0;
	}

	fill_common(e, VRAMGUARD_EVENT_ALLOC);
	e->dev_ptr = dev_ptr;
	e->size = pending->bytesize;
	bpf_ringbuf_submit(e, 0);

	bpf_map_delete_elem(&pending_allocs, &key);
	return 0;
}

/* entry: cuMemFree_v2(CUdeviceptr dptr) — the moment we care about
 * most: from here until the scrubber's interposed memset completes
 * (see preload/vramguard_scrubber.c) is the exposure window. */
SEC("uprobe/cuMemFree_v2")
int BPF_KPROBE(handle_cu_mem_free, __u64 dev_ptr)
{
	struct vramguard_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0; /* ring buffer full — drop, don't block the caller */

	fill_common(e, VRAMGUARD_EVENT_FREE);
	e->dev_ptr = dev_ptr;
	e->size = 0; /* agent fills this in from its own alloc table */
	bpf_ringbuf_submit(e, 0);
	return 0;
}
