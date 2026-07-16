/*
 * vramguard.h — shared event layout between the eBPF program
 * (vramguard.bpf.c) and the Go userspace loader (cmd/vramguard-agent).
 *
 * Keep this struct's layout in sync with the Go-side `Event` struct
 * in cmd/vramguard-agent/main.go (field order and sizes must match
 * exactly — this is raw bytes over a BPF ringbuf, not a serialized
 * format like JSON/protobuf).
 */

#ifndef VRAMGUARD_H
#define VRAMGUARD_H

#define TASK_COMM_LEN 16

#define VRAMGUARD_EVENT_ALLOC 0
#define VRAMGUARD_EVENT_FREE  1

/* Single tagged event type covers both cuMemAlloc_v2 (on return, once
 * the device pointer is known) and cuMemFree_v2 (on entry). Using one
 * struct/one ringbuf keeps ordering guarantees simple: the agent sees
 * alloc and free events for the same dev_ptr in the order they truly
 * happened, without having to merge two separate buffers. */
struct vramguard_event {
	__u8  kind;             /* VRAMGUARD_EVENT_ALLOC or _FREE           */
	__u8  _pad[7];          /* explicit padding, keep struct 8-aligned  */
	__u64 timestamp_ns;     /* bpf_ktime_get_ns() at hook time          */
	__u32 pid;              /* userspace PID                            */
	__u32 tid;              /* thread id                                */
	__u64 dev_ptr;          /* CUdeviceptr involved                     */
	__u64 size;             /* bytesize (alloc: requested; free: 0,
	                          * agent fills in from its alloc table)    */
	char  comm[TASK_COMM_LEN]; /* process name, e.g. "python3"          */
};

/* Per-thread scratch state used to correlate cuMemAlloc_v2's entry
 * (where we see the out-param address and requested size) with its
 * return (where the actual device pointer becomes readable). Keyed by
 * pid_tgid in a BPF_MAP_TYPE_HASH — see vramguard.bpf.c. */
struct pending_alloc {
	__u64 dptr_out_addr; /* userspace address of the CUdeviceptr* out-param */
	__u64 bytesize;
};

#endif /* VRAMGUARD_H */
