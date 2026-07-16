// Command vramguard-agent loads the vramguard eBPF program, attaches it
// to libcuda.so's driver-API alloc/free entry points, and streams
// structured JSONL telemetry describing every GPU memory allocation and
// free call it sees system-wide.
//
// This is the *audit* half of vramguard's defense-in-depth design:
//   - preload/vramguard_scrubber.c is the *enforcement* half — an
//     LD_PRELOAD interposer that actually zeroes a GPU buffer before
//     freeing it, for processes that load it.
//   - this agent independently observes the real libcuda.so entry
//     points at the kernel/uprobe level, so it can detect the case
//     where the interposer was bypassed or never loaded (e.g. a
//     statically-linked binary, or a container that didn't set
//     LD_PRELOAD) — something the interposer alone can't see, because
//     it can't observe processes it isn't loaded into.
//
// Build:
//
//	go build -o vramguard-agent ./cmd/vramguard-agent
//
// Requires the compiled BPF object (see ../ebpf, built via ../Makefile)
// and CAP_BPF + CAP_SYS_ADMIN (or root) to load and attach.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	eventAlloc uint8 = 0
	eventFree  uint8 = 1
)

// rawEvent mirrors struct vramguard_event in ebpf/vramguard.h byte-for-byte.
// Field order and sizes MUST match the C struct exactly.
type rawEvent struct {
	Kind         uint8
	_            [7]byte // padding to match C's explicit _pad[7]
	TimestampNs  uint64
	PID          uint32
	TID          uint32
	DevPtr       uint64
	Size         uint64
	Comm         [16]byte
}

// TelemetryRecord is the JSONL shape written to the output stream —
// this is the schema the dashboard and any other consumer should rely
// on, not the raw C struct layout above.
type TelemetryRecord struct {
	Kind      string `json:"kind"` // "alloc" | "free"
	TimeNs    uint64 `json:"ts_ns"`
	PID       uint32 `json:"pid"`
	TID       uint32 `json:"tid"`
	DevPtr    string `json:"dev_ptr"` // hex, e.g. "0x7f9a12bc4000"
	SizeBytes uint64 `json:"size_bytes"`
	Comm      string `json:"comm"`
	Tenant    string `json:"tenant"` // best-effort, derived from cgroup path
}

func main() {
	var (
		bpfObjPath  = flag.String("bpf-obj", "vramguard.bpf.o", "path to compiled eBPF object")
		libcudaPath = flag.String("libcuda", autoDetectLibcuda(), "path to libcuda.so to attach uprobes to")
		outPath     = flag.String("out", "-", "output path for JSONL telemetry ('-' for stdout)")
	)
	flag.Parse()

	if *libcudaPath == "" {
		log.Fatal("could not auto-detect libcuda.so; pass -libcuda=/path/to/libcuda.so.1")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock rlimit (are you root / CAP_SYS_RESOURCE?): %v", err)
	}

	spec, err := ebpf.LoadCollectionSpec(*bpfObjPath)
	if err != nil {
		log.Fatalf("loading BPF spec from %s (did you run `make -C ebpf`?): %v", *bpfObjPath, err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			log.Fatalf("BPF verifier rejected program:\n%+v", ve)
		}
		log.Fatalf("loading BPF collection: %v", err)
	}
	defer coll.Close()

	ex, err := link.OpenExecutable(*libcudaPath)
	if err != nil {
		log.Fatalf("opening %s for uprobe attachment: %v", *libcudaPath, err)
	}

	attach := func(name string, prog *ebpf.Program, ret bool) link.Link {
		var l link.Link
		var e error
		if ret {
			l, e = ex.Uretprobe(name, prog, nil)
		} else {
			l, e = ex.Uprobe(name, prog, nil)
		}
		if e != nil {
			log.Fatalf("attaching to %s (ret=%v): %v — is this a stripped libcuda? try nm -D on it to confirm the symbol exists", name, ret, e)
		}
		return l
	}

	links := []link.Link{
		attach("cuMemAlloc_v2", coll.Programs["handle_cu_mem_alloc_entry"], false),
		attach("cuMemAlloc_v2", coll.Programs["handle_cu_mem_alloc_ret"], true),
		attach("cuMemFree_v2", coll.Programs["handle_cu_mem_free"], false),
	}
	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		log.Fatalf("opening ringbuf reader: %v", err)
	}
	defer rd.Close()

	out := os.Stdout
	if *outPath != "-" {
		f, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Fatalf("opening output file %s: %v", *outPath, err)
		}
		defer f.Close()
		out = f
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		rd.Close() // unblocks rd.Read() below
	}()

	log.Printf("vramguard-agent attached to %s, streaming telemetry to %s", *libcudaPath, *outPath)

	enc := json.NewEncoder(out)
	allocTenants := map[uint32]string{} // pid -> tenant, cached to avoid repeat /proc reads

	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("ringbuf read error: %v", err)
			continue
		}

		var ev rawEvent
		if len(record.RawSample) < int(unsafeSizeofRawEvent()) {
			continue
		}
		if err := bytesToRawEvent(record.RawSample, &ev); err != nil {
			log.Printf("decoding event: %v", err)
			continue
		}

		tenant, ok := allocTenants[ev.PID]
		if !ok {
			tenant = tenantForPID(ev.PID)
			allocTenants[ev.PID] = tenant
		}

		kind := "alloc"
		if ev.Kind == eventFree {
			kind = "free"
		}

		rec := TelemetryRecord{
			Kind:      kind,
			TimeNs:    ev.TimestampNs,
			PID:       ev.PID,
			TID:       ev.TID,
			DevPtr:    fmt.Sprintf("0x%x", ev.DevPtr),
			SizeBytes: ev.Size,
			Comm:      strings.TrimRight(string(ev.Comm[:]), "\x00"),
			Tenant:    tenant,
		}
		if err := enc.Encode(rec); err != nil {
			log.Printf("writing telemetry record: %v", err)
		}
	}
}

// bytesToRawEvent decodes the ringbuf's raw bytes into rawEvent using
// explicit little-endian field reads, rather than an unsafe pointer
// cast, so this stays correct regardless of Go struct padding rules.
func bytesToRawEvent(b []byte, ev *rawEvent) error {
	if len(b) < 48 { // 1 + 7 pad + 8 + 4 + 4 + 8 + 8 + 16 == 56, but tolerate trims
		return fmt.Errorf("short event: %d bytes", len(b))
	}
	ev.Kind = b[0]
	ev.TimestampNs = binary.LittleEndian.Uint64(b[8:16])
	ev.PID = binary.LittleEndian.Uint32(b[16:20])
	ev.TID = binary.LittleEndian.Uint32(b[20:24])
	ev.DevPtr = binary.LittleEndian.Uint64(b[24:32])
	ev.Size = binary.LittleEndian.Uint64(b[32:40])
	copy(ev.Comm[:], b[40:56])
	return nil
}

func unsafeSizeofRawEvent() uintptr {
	// 1 (kind) + 7 (pad) + 8 + 4 + 4 + 8 + 8 + 16 = 56 bytes
	return 56
}

// tenantForPID makes a best-effort guess at which "tenant" a PID
// belongs to by reading its cgroup path — the last path component is
// typically the container ID under Docker/containerd/Kubernetes.
// Falls back to "pid-<n>" if no container cgroup is found (e.g. bare
// metal / no container runtime), which is expected and fine for local
// testing.
func tenantForPID(pid uint32) string {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(int(pid)), "cgroup"))
	if err != nil {
		return fmt.Sprintf("pid-%d", pid)
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		parts := strings.Split(line, "/")
		last := strings.TrimSpace(parts[len(parts)-1])
		if len(last) >= 12 { // heuristic: container IDs are long hex strings
			if len(last) > 12 {
				last = last[:12]
			}
			return last
		}
	}
	return fmt.Sprintf("pid-%d", pid)
}

// autoDetectLibcuda tries a handful of well-known install paths for
// libcuda.so.1 across common distros. Returns "" if none are found —
// callers should fall back to requiring -libcuda explicitly.
func autoDetectLibcuda() string {
	candidates := []string{
		"/usr/lib/x86_64-linux-gnu/libcuda.so.1",
		"/usr/lib64/libcuda.so.1",
		"/usr/local/cuda/lib64/stubs/libcuda.so",
		"/usr/lib/wsl/lib/libcuda.so.1", // WSL2 GPU passthrough
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

var _ = time.Now // keep time imported for future latency metrics without churn
