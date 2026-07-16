// SPDX-License-Identifier: MIT
/*
 * vramguard_scrubber.c — LD_PRELOAD interposer that zeroes a CUDA
 * device memory block *before* it is actually freed.
 *
 * This is the enforcement half of vramguard (see ../ebpf for the
 * audit half). It works by the classic dynamic-linker interposition
 * trick: LD_PRELOAD puts this shared object ahead of libcuda.so in
 * the symbol resolution order, so when the target process calls
 * cuMemFree_v2(), it actually calls *our* cuMemFree_v2() first. We
 * synchronously scrub the buffer with cuMemsetD8_v2(), log the
 * action, and only then call the real cuMemFree_v2() (resolved via
 * dlsym(RTLD_NEXT, ...)) to actually release it.
 *
 * This only protects processes that are launched with this library
 * preloaded (LD_PRELOAD=/path/to/libvramguard_scrubber.so). A process
 * that bypasses this (statically linked, or LD_PRELOAD stripped by a
 * container escape) is NOT protected by this file alone — that gap is
 * exactly what the independent eBPF audit agent in ../ebpf and
 * ../cmd/vramguard-agent is designed to detect.
 *
 * Build: see ./Makefile. Requires the CUDA toolkit's headers (cuda.h)
 * to build against the real driver API types; a minimal fallback
 * declaration is provided below (compile with -DVRAMGUARD_NO_CUDA_H)
 * for environments without the CUDA toolkit installed, so the file at
 * least compiles for review — it obviously won't function without a
 * real libcuda.so at runtime.
 *
 * Use:
 *   LD_PRELOAD=./libvramguard_scrubber.so \
 *   VRAMGUARD_SCRUB_LOG=/var/log/vramguard/scrub.jsonl \
 *   python3 your_cuda_workload.py
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>

#ifdef VRAMGUARD_NO_CUDA_H
/* Minimal stand-ins for the public CUDA Driver API types/signatures,
 * so this file can be read/compiled without the CUDA toolkit present.
 * These match NVIDIA's public cuda.h declarations. Do NOT use this
 * path for a real build — install the CUDA toolkit and build without
 * -DVRAMGUARD_NO_CUDA_H so the real headers are used. */
typedef unsigned long long CUdeviceptr;
typedef int CUresult;
#define CUDA_SUCCESS 0
extern CUresult cuMemsetD8_v2(CUdeviceptr dstDevice, unsigned char uc, size_t N);
extern CUresult cuMemFree_v2(CUdeviceptr dptr);
#else
#include <cuda.h>
#endif

typedef CUresult (*cuMemFree_v2_fn)(CUdeviceptr);
typedef CUresult (*cuMemsetD8_v2_fn)(CUdeviceptr, unsigned char, size_t);
typedef CUresult (*cuMemGetAddressRange_v2_fn)(CUdeviceptr *, size_t *, CUdeviceptr);

static cuMemFree_v2_fn real_cuMemFree_v2 = NULL;
static cuMemsetD8_v2_fn real_cuMemsetD8_v2 = NULL;
static cuMemGetAddressRange_v2_fn real_cuMemGetAddressRange_v2 = NULL;

static long g_log_fd = -1;

__attribute__((constructor))
static void vramguard_init(void)
{
	real_cuMemFree_v2 = (cuMemFree_v2_fn)dlsym(RTLD_NEXT, "cuMemFree_v2");
	real_cuMemsetD8_v2 = (cuMemsetD8_v2_fn)dlsym(RTLD_NEXT, "cuMemsetD8_v2");
	real_cuMemGetAddressRange_v2 =
		(cuMemGetAddressRange_v2_fn)dlsym(RTLD_NEXT, "cuMemGetAddressRange_v2");

	if (!real_cuMemFree_v2 || !real_cuMemsetD8_v2) {
		fprintf(stderr,
			"[vramguard_scrubber] FATAL: could not resolve real CUDA "
			"symbols via dlsym — is libcuda.so actually loaded in this "
			"process? Refusing to load unsafely.\n");
		/* We deliberately do not abort() the host process here — a
		 * process with no CUDA usage at all (e.g. a control-plane
		 * process that happens to inherit LD_PRELOAD from its parent)
		 * should not crash. cuMemFree_v2 below is written defensively
		 * to fall back to a no-op passthrough if these are NULL. */
	}

	const char *log_path = getenv("VRAMGUARD_SCRUB_LOG");
	if (log_path && *log_path) {
		g_log_fd = open(log_path, O_CREAT | O_WRONLY | O_APPEND, 0644);
		if (g_log_fd < 0) {
			perror("[vramguard_scrubber] opening VRAMGUARD_SCRUB_LOG");
		}
	}
}

static long long now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void log_scrub_event(CUdeviceptr dptr, size_t size, long long duration_ns,
			     int scrub_ok)
{
	if (g_log_fd < 0)
		return;

	char line[256];
	int n = snprintf(line, sizeof(line),
		"{\"event\":\"pre_free_scrub\",\"ts_ns\":%lld,\"pid\":%d,"
		"\"dev_ptr\":\"0x%llx\",\"size_bytes\":%zu,"
		"\"duration_ns\":%lld,\"scrub_ok\":%s}\n",
		now_ns(), (int)getpid(), (unsigned long long)dptr, size,
		duration_ns, scrub_ok ? "true" : "false");

	if (n > 0) {
		/* flock keeps concurrent writers from a multi-threaded
		 * process (or multiple processes sharing one log path)
		 * from interleaving partial lines. */
		flock(g_log_fd, LOCK_EX);
		write(g_log_fd, line, (size_t)n);
		flock(g_log_fd, LOCK_UN);
	}
}

/*
 * The actual interposed symbol. Signature must match cuMemFree_v2
 * exactly for the dynamic linker to swap it in transparently.
 */
CUresult cuMemFree_v2(CUdeviceptr dptr)
{
	if (!real_cuMemFree_v2) {
		/* Symbols didn't resolve at init — nothing we can safely do
		 * except let the caller fail the way it would without us. */
		return -1;
	}
	if (!real_cuMemsetD8_v2) {
		/* Can't scrub without cuMemsetD8_v2 — pass through rather
		 * than silently skipping protection without telling anyone. */
		fprintf(stderr,
			"[vramguard_scrubber] WARNING: cuMemsetD8_v2 unavailable, "
			"freeing 0x%llx WITHOUT scrubbing\n",
			(unsigned long long)dptr);
		return real_cuMemFree_v2(dptr);
	}

	size_t size = 0;
	CUdeviceptr base = dptr;
	if (real_cuMemGetAddressRange_v2) {
		/* dptr may be an offset into a larger allocation; resolve the
		 * true base + size so we scrub the whole block, not a slice
		 * of it. If this call fails we still proceed treating dptr
		 * as the base with size 0 (see fallback below). */
		real_cuMemGetAddressRange_v2(&base, &size, dptr);
	}

	long long t0 = now_ns();
	int scrub_ok = 1;
	if (size > 0) {
		CUresult r = real_cuMemsetD8_v2(base, 0x00, size);
		scrub_ok = (r == CUDA_SUCCESS);
		if (!scrub_ok) {
			fprintf(stderr,
				"[vramguard_scrubber] WARNING: scrub of 0x%llx "
				"(%zu bytes) returned CUresult=%d\n",
				(unsigned long long)base, size, (int)r);
		}
	} else {
		/* Couldn't determine size (no cuMemGetAddressRange_v2, or it
		 * failed) — we intentionally do NOT guess a size and memset
		 * an unknown range, since overshooting could corrupt an
		 * adjacent live allocation. Log this so it's visible to the
		 * audit trail instead of failing silently. */
		scrub_ok = 0;
		fprintf(stderr,
			"[vramguard_scrubber] WARNING: could not determine size "
			"for 0x%llx — skipping scrub, freeing as-is\n",
			(unsigned long long)dptr);
	}
	long long duration_ns = now_ns() - t0;

	log_scrub_event(base, size, duration_ns, scrub_ok);

	return real_cuMemFree_v2(dptr);
}
