#!/usr/bin/env python3
"""
vramguard_dashboard.py
======================
Live terminal dashboard for vramguard. Pure Python standard library (no
external deps like `rich` required — uses ANSI escape codes directly so
it runs anywhere out of the box).

Two modes:

  --simulate (default when no --telemetry is given)
      Runs the original in-process simulation: "VRAM" is a Python dict
      guarded by a lock, the "eBPF uprobe" is a plain function call, and
      the "ring buffer" is a queue.Queue. Nothing touches real GPU
      drivers, kernel memory, or hardware. Good for demos, portfolios,
      and CI — no root, no GPU required.

  --telemetry /path/to/telemetry.jsonl --scrub-log /path/to/scrub.jsonl
      Tails REAL output from the two other components in this repo:
        - cmd/vramguard-agent (Go, eBPF-backed) writes telemetry.jsonl,
          one JSON object per GPU alloc/free event it observes.
        - preload/vramguard_scrubber.c (LD_PRELOAD) writes scrub.jsonl,
          one JSON object per buffer it actually scrubbed before freeing.
      This mode requires those two components built and running against
      a real GPU workload (see workload/cuda_workload.py). This script
      itself still doesn't touch the GPU directly — it just visualizes
      the JSONL streams they produce.

Run:
    python3 vramguard_dashboard.py --simulate
    python3 vramguard_dashboard.py --telemetry /tmp/vramguard/telemetry.jsonl \\
                                    --scrub-log /tmp/vramguard/scrub.jsonl

Quit:
    Ctrl+C
"""

import argparse
import json
import os
import sys
import time
import random
import shutil
import queue
import threading
from dataclasses import dataclass, field
from collections import deque
from typing import Dict, Optional

# ─── ANSI HELPERS ──────────────────────────────────────────────────────

CSI = "\x1b["
RESET = f"{CSI}0m"
BOLD = f"{CSI}1m"
DIM = f"{CSI}2m"
HIDE_CURSOR = f"{CSI}?25l"
SHOW_CURSOR = f"{CSI}?25h"
CLEAR_SCREEN = f"{CSI}2J{CSI}H"

def fg(r, g, b):
    return f"{CSI}38;2;{r};{g};{b}m"

COL_HEADER = fg(120, 200, 255)
COL_OK = fg(80, 220, 120)
COL_WARN = fg(255, 190, 60)
COL_ALERT = fg(255, 90, 90)
COL_MUTED = fg(140, 140, 150)
COL_TENANT_A = fg(180, 140, 255)
COL_TENANT_B = fg(255, 140, 180)


def color_for_tenant(name: str) -> str:
    palette = [COL_TENANT_A, COL_TENANT_B, fg(140, 220, 255), fg(255, 210, 120)]
    return palette[hash(name) % len(palette)]


# ─── SIMULATED DATA MODEL ──────────────────────────────────────────────

@dataclass
class VramFreeEvent:
    pid: int
    tenant_id: str
    dev_ptr: str
    size_mb: int


@dataclass
class LogLine:
    ts: float
    level: str  # "info" | "warn" | "alert" | "ok"
    text: str


class VirtualVRAM:
    """Simulates physical GPU VRAM entirely in user-space RAM (a dict)."""

    def __init__(self, total_capacity_mb: int = 8192):
        self.capacity = total_capacity_mb
        self.matrix: Dict[str, dict] = {}
        self.lock = threading.Lock()

    def used_mb(self) -> int:
        with self.lock:
            return sum(v["size"] for v in self.matrix.values())

    def allocate(self, tenant_id: str, pid: int, address: str, size_mb: int, payload: str):
        with self.lock:
            self.matrix[address] = {
                "tenant": tenant_id,
                "pid": pid,
                "size": size_mb,
                "data": payload,
                "sanitized": False,
                "timestamp": time.time(),
            }

    def free_telemetry_trigger(self, address: str) -> Optional[VramFreeEvent]:
        """Simulated hook point where a user-space free()/dealloc call happens."""
        with self.lock:
            meta = self.matrix.get(address)
            if not meta:
                return None
            return VramFreeEvent(
                pid=meta["pid"], tenant_id=meta["tenant"],
                dev_ptr=address, size_mb=meta["size"],
            )

    def read_unsafe(self, address: str) -> str:
        """Simulated side-channel read of a not-yet-sanitized block."""
        with self.lock:
            meta = self.matrix.get(address)
            if not meta:
                return "[EMPTY/NULL]"
            return meta["data"]

    def sanitize_block(self, address: str):
        with self.lock:
            meta = self.matrix.get(address)
            if meta:
                meta["data"] = "0x00" * meta["size"]
                meta["sanitized"] = True

    def evict(self, address: str):
        with self.lock:
            self.matrix.pop(address, None)

    def snapshot(self):
        with self.lock:
            return {k: dict(v) for k, v in self.matrix.items()}


# ─── SHARED STATE FOR THE DASHBOARD ────────────────────────────────────

class DashboardState:
    def __init__(self, log_capacity: int = 12):
        self.lock = threading.Lock()
        self.log: deque[LogLine] = deque(maxlen=log_capacity)
        self.total_allocations = 0
        self.total_frees = 0
        self.total_sanitized = 0
        self.leak_window_events = 0  # times a scrape happened before sanitize
        self.start_time = time.time()

    def push(self, level: str, text: str):
        with self.lock:
            self.log.append(LogLine(ts=time.time(), level=level, text=text))

    def snapshot_log(self):
        with self.lock:
            return list(self.log)


STATE = DashboardState()
RING_BUFFER: "queue.Queue[VramFreeEvent]" = queue.Queue()
gpu_vram = VirtualVRAM()
STOP = threading.Event()

TENANTS = ["Tenant-A", "Tenant-B", "Tenant-C", "Tenant-D"]
SECRET_TEMPLATES = [
    "CONFIDENTIAL_KEY={{TOKEN_{n}}}",
    "MODEL_WEIGHTS_SHARD_{n}=0x9F...",
    "SESSION_SECRET_{n}=aGVsbG8gd29ybGQ",
    "CUSTOMER_PII_BLOB_{n}",
]


# ─── MOCK TELEMETRY ENGINE (SIMULATED eBPF UPROBE) ────────────────────

def mock_ebpf_uprobe(address: str):
    """Simulated eBPF uprobe: fires the instant a 'free' call happens."""
    event = gpu_vram.free_telemetry_trigger(address)
    if event:
        RING_BUFFER.put(event)


# ─── SAFE ERASER DAEMON (DEFENSIVE CONSUMER) ──────────────────────────

def vramguard_daemon():
    STATE.push("ok", "vramguard daemon attached to virtual telemetry buffer")
    while not STOP.is_set():
        try:
            event = RING_BUFFER.get(timeout=0.25)
        except queue.Empty:
            continue

        STATE.push(
            "warn",
            f"free() event: pid={event.pid} tenant={event.tenant_id} "
            f"ptr={event.dev_ptr} ({event.size_mb}MB)",
        )

        # Small simulated processing latency — this is the "exposure window"
        time.sleep(random.uniform(0.05, 0.2))

        residual = gpu_vram.read_unsafe(event.dev_ptr)
        if residual not in ("[EMPTY/NULL]",) and not residual.startswith("0x00"):
            STATE.push("alert", f"pre-wipe residual data present at {event.dev_ptr}")

        gpu_vram.sanitize_block(event.dev_ptr)
        with STATE.lock:
            STATE.total_sanitized += 1
        STATE.push("ok", f"sanitized {event.dev_ptr} — block zeroed")

        time.sleep(random.uniform(0.3, 0.8))
        gpu_vram.evict(event.dev_ptr)
        RING_BUFFER.task_done()


# ─── MOCK WORKLOAD GENERATOR (SIMULATED TENANT TRAFFIC) ───────────────

def workload_generator():
    """Randomized tenants allocate, then free, memory blocks over time."""
    counter = 0
    while not STOP.is_set():
        counter += 1
        tenant = random.choice(TENANTS)
        pid = random.randint(1000, 9999)
        addr = f"0x7f{random.randint(0x1000_0000, 0xffff_ffff):08x}"
        size = random.choice([128, 256, 512, 1024])
        secret = random.choice(SECRET_TEMPLATES).format(n=counter)

        gpu_vram.allocate(tenant, pid, addr, size, secret)
        with STATE.lock:
            STATE.total_allocations += 1
        STATE.push("info", f"{tenant} (pid {pid}) allocated {size}MB at {addr}")

        time.sleep(random.uniform(0.6, 1.6))

        # Occasionally simulate a rival tenant probing before the free
        if random.random() < 0.25:
            scraped = gpu_vram.read_unsafe(addr)
            if "0x00" not in scraped[:4]:
                STATE.push("alert", f"side-channel probe on {addr} by rival container")

        mock_ebpf_uprobe(addr)
        with STATE.lock:
            STATE.total_frees += 1
        time.sleep(random.uniform(0.4, 1.0))


# ─── RENDERING ─────────────────────────────────────────────────────────

LEVEL_STYLE = {
    "info": (COL_MUTED, "·"),
    "warn": (COL_WARN, "⚠"),
    "alert": (COL_ALERT, "✖"),
    "ok": (COL_OK, "✓"),
}


def pad(s: str, width: int) -> str:
    # width based on visible chars, ignoring ANSI codes
    visible_len = len(strip_ansi(s))
    if visible_len >= width:
        return s
    return s + " " * (width - visible_len)


def strip_ansi(s: str) -> str:
    out, i, n = [], 0, len(s)
    while i < n:
        if s[i] == "\x1b":
            j = s.find("m", i)
            i = j + 1 if j != -1 else n
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def render() -> str:
    cols, rows = shutil.get_terminal_size((100, 32))
    width = max(70, min(cols, 120))

    snap = gpu_vram.snapshot()
    with STATE.lock:
        allocations = STATE.total_allocations
        frees = STATE.total_frees
        sanitized = STATE.total_sanitized
        uptime = time.time() - STATE.start_time
        log_lines = list(STATE.log)

    used = sum(v["size"] for v in snap.values())
    cap = gpu_vram.capacity
    bar_width = width - 20
    filled = int(bar_width * min(used / cap, 1.0)) if cap else 0
    bar = f"{COL_OK}{'█' * filled}{COL_MUTED}{'░' * (bar_width - filled)}{RESET}"

    lines = []
    title = " vramguard — multi-tenant VRAM isolation monitor (SIMULATED) "
    lines.append(f"{COL_HEADER}{BOLD}{title.center(width, '═')}{RESET}")
    lines.append(
        f" {COL_MUTED}uptime{RESET} {uptime:6.1f}s   "
        f"{COL_MUTED}allocs{RESET} {allocations:<5} "
        f"{COL_MUTED}frees{RESET} {frees:<5} "
        f"{COL_MUTED}sanitized{RESET} {COL_OK}{sanitized}{RESET}"
    )
    lines.append(f" VRAM  [{bar}] {used:>5}/{cap} MB")
    lines.append(f"{COL_MUTED}{'─' * width}{RESET}")

    # Memory matrix table
    lines.append(f" {BOLD}{'ADDRESS':<16}{'TENANT':<12}{'PID':<8}{'SIZE':<8}{'STATUS'}{RESET}")
    if not snap:
        lines.append(f" {COL_MUTED}(no active allocations){RESET}")
    else:
        for addr, meta in list(snap.items())[-8:]:
            tcolor = color_for_tenant(meta["tenant"])
            status = f"{COL_OK}sanitized{RESET}" if meta["sanitized"] else f"{COL_WARN}live{RESET}"
            lines.append(
                f" {addr:<16}{tcolor}{meta['tenant']:<12}{RESET}"
                f"{meta['pid']:<8}{meta['size']:<6}MB {status}"
            )

    lines.append(f"{COL_MUTED}{'─' * width}{RESET}")
    lines.append(f" {BOLD}EVENT LOG{RESET}")
    if not log_lines:
        lines.append(f" {COL_MUTED}(waiting for events…){RESET}")
    else:
        for entry in log_lines[-10:]:
            style, icon = LEVEL_STYLE[entry.level]
            t = time.strftime("%H:%M:%S", time.localtime(entry.ts))
            lines.append(f" {COL_MUTED}{t}{RESET} {style}{icon} {entry.text}{RESET}")

    lines.append(f"{COL_MUTED}{'─' * width}{RESET}")
    lines.append(f" {DIM}Ctrl+C to quit — this is a pure user-space simulation, no real GPU/kernel access.{RESET}")

    return "\n".join(pad(l, width) for l in lines)


def render_loop():
    print(HIDE_CURSOR, end="")
    try:
        while not STOP.is_set():
            print(CLEAR_SCREEN + render(), end="", flush=True)
            time.sleep(0.25)
    finally:
        print(SHOW_CURSOR, end="")


# ─── REAL-MODE FILE TAILERS ─────────────────────────────────────────────
# These read JSONL files produced by cmd/vramguard-agent (Go) and
# preload/vramguard_scrubber.c (C) and translate them into the same
# gpu_vram / STATE model the simulation uses, so render() works
# unmodified in either mode.

def _tail_lines(path: str):
    """Yield new lines appended to `path`, like `tail -f`. Blocks until
    the file exists, then follows it (handles truncation/rotation by
    reopening if the file shrinks)."""
    while not STOP.is_set() and not os.path.exists(path):
        time.sleep(0.5)
    if STOP.is_set():
        return

    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        while not STOP.is_set():
            line = f.readline()
            if not line:
                # Detect truncation (e.g. log rotated) and reopen from start
                try:
                    if os.path.getsize(path) < pos:
                        f.seek(0)
                        pos = 0
                except OSError:
                    pass
                time.sleep(0.2)
                continue
            pos = f.tell()
            yield line


def telemetry_tailer(path: str):
    """Consumes JSONL from cmd/vramguard-agent: {"kind": "alloc"|"free", ...}"""
    STATE.push("ok", f"tailing real agent telemetry: {path}")
    for line in _tail_lines(path):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue

        addr = rec.get("dev_ptr", "0x0")
        tenant = rec.get("tenant", "unknown")
        pid = rec.get("pid", 0)
        size = rec.get("size_bytes", 0)
        comm = rec.get("comm", "")

        if rec.get("kind") == "alloc":
            gpu_vram.allocate(tenant, pid, addr, size or 1, f"(real GPU buffer, {comm})")
            with STATE.lock:
                STATE.total_allocations += 1
            STATE.push("info", f"{tenant} (pid {pid}, {comm}) allocated {size}B at {addr}")
        elif rec.get("kind") == "free":
            with STATE.lock:
                STATE.total_frees += 1
            STATE.push("warn", f"free() observed: pid={pid} tenant={tenant} ptr={addr}")
            # Real free events don't guarantee an immediate scrub-log
            # line has arrived yet — leave the block marked live until
            # scrub_tailer confirms it, then evict on a short delay so
            # it's visible in the table for at least one render cycle.
            def delayed_evict(a=addr):
                time.sleep(1.5)
                gpu_vram.evict(a)
            threading.Thread(target=delayed_evict, daemon=True).start()


def scrub_tailer(path: str):
    """Consumes JSONL from preload/vramguard_scrubber.c:
    {"event": "pre_free_scrub", "dev_ptr": ..., "scrub_ok": bool, ...}"""
    STATE.push("ok", f"tailing real scrubber log: {path}")
    for line in _tail_lines(path):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("event") != "pre_free_scrub":
            continue

        addr = rec.get("dev_ptr", "0x0")
        ok = rec.get("scrub_ok", False)
        duration_ns = rec.get("duration_ns", 0)

        if ok:
            gpu_vram.sanitize_block(addr)
            with STATE.lock:
                STATE.total_sanitized += 1
            STATE.push("ok", f"scrubbed {addr} in {duration_ns/1e6:.2f}ms")
        else:
            STATE.push("alert", f"scrub FAILED or skipped for {addr} — see agent logs")


# ─── ENTRY POINT ────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(description="vramguard live terminal dashboard")
    p.add_argument("--simulate", action="store_true",
                    help="run the in-process simulation (default if --telemetry is not given)")
    p.add_argument("--telemetry", metavar="PATH",
                    help="path to telemetry.jsonl written by cmd/vramguard-agent")
    p.add_argument("--scrub-log", metavar="PATH",
                    help="path to scrub.jsonl written by preload/vramguard_scrubber.c")
    return p.parse_args()


def main():
    args = parse_args()
    real_mode = bool(args.telemetry)

    if real_mode:
        threads = [threading.Thread(target=telemetry_tailer, args=(args.telemetry,), daemon=True)]
        if args.scrub_log:
            threads.append(threading.Thread(target=scrub_tailer, args=(args.scrub_log,), daemon=True))
        else:
            STATE.push("warn", "no --scrub-log given — scrub status won't update in this view")
    else:
        threads = [
            threading.Thread(target=vramguard_daemon, daemon=True),
            threading.Thread(target=workload_generator, daemon=True),
        ]

    for t in threads:
        t.start()

    try:
        render_loop()
    except KeyboardInterrupt:
        pass
    finally:
        STOP.set()
        print(SHOW_CURSOR + RESET)
        print("\n[vramguard] dashboard stopped.")


if __name__ == "__main__":
    main()
