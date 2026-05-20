//go:build linux

// Package observer provides a Linux eBPF-based system event observer.
// Before building on Linux, compile the eBPF bytecode:
//
//	go generate ./internal/observer/
//
// This requires clang + Linux kernel headers on the build host.
package observer

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -type event Monitor ../../ebpf/monitor.c

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// cEvent mirrors the C struct event in monitor.c exactly.
// Field order and sizes must match.
type cEvent struct {
	TimestampNs uint64
	Type        uint32
	PID         uint32
	PPID        uint32
	UID         uint32
	Ret         int32
	Comm        [16]byte
	Path        [256]byte
	Args        [128]byte
	SrcIP       [16]byte
	DstIP       [16]byte
	SrcPort     uint16
	DstPort     uint16
	Proto       uint8
	Pad         [3]byte
}

// LinuxObserver attaches eBPF tracepoints and streams events via ring buffer.
type LinuxObserver struct {
	objs  MonitorObjects
	links []link.Link
	rd    *ringbuf.Reader
}

// New returns the platform Observer for Linux.
func New() (Observer, error) {
	// Kernels < 5.11 require raising RLIMIT_MEMLOCK.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}

	if err := checkKernelVersion(5, 8); err != nil {
		return nil, err
	}

	o := &LinuxObserver{}
	if err := loadMonitorObjects(&o.objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF objects: %w\n"+
			"Hint: run 'go generate ./internal/observer/' on a Linux host with clang to compile eBPF bytecode", err)
	}

	// Set own_pid so the eBPF programs skip our events.
	ownPID := uint32(os.Getpid())
	if err := o.objs.MonitorMaps.OwnPid.Put(uint32(0), ownPID); err != nil {
		// Not fatal — just means we'll see our own events.
		_ = err
	}

	return o, nil
}

func (o *LinuxObserver) Subscribe(ctx context.Context) (<-chan Event, error) {
	attach := func(group, name string, prog *ebpf.Program) error {
		l, err := link.Tracepoint(group, name, prog, nil)
		if err != nil {
			return fmt.Errorf("attach %s/%s: %w", group, name, err)
		}
		o.links = append(o.links, l)
		return nil
	}

	if err := attach("syscalls", "sys_enter_execve", o.objs.TraceExecve); err != nil {
		return nil, err
	}
	if err := attach("syscalls", "sys_enter_openat", o.objs.TraceOpenat); err != nil {
		return nil, err
	}
	if err := attach("syscalls", "sys_enter_connect", o.objs.TraceConnect); err != nil {
		return nil, err
	}
	if err := attach("sched", "sched_process_exit", o.objs.TraceExit); err != nil {
		return nil, err
	}

	rd, err := ringbuf.NewReader(o.objs.MonitorMaps.Events)
	if err != nil {
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	o.rd = rd

	ch := make(chan Event, 512)
	go func() {
		defer close(ch)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			record, err := rd.Read()
			if err != nil {
				return
			}
			ev, ok := parseCEvent(record.RawSample)
			if !ok {
				continue
			}
			select {
			case ch <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()

	return ch, nil
}

func (o *LinuxObserver) Close() error {
	if o.rd != nil {
		o.rd.Close()
	}
	for _, l := range o.links {
		l.Close()
	}
	return o.objs.Close()
}

func parseCEvent(raw []byte) (Event, bool) {
	if len(raw) < int(unsafe.Sizeof(cEvent{})) {
		return Event{}, false
	}

	var c cEvent
	// Use unsafe pointer cast for zero-copy struct read.
	c = *(*cEvent)(unsafe.Pointer(&raw[0]))

	ev := Event{
		Timestamp:  time.Unix(0, int64(c.TimestampNs)),
		ReturnCode: c.Ret,
		Process: ProcessInfo{
			PID:  c.PID,
			PPID: c.PPID,
			UID:  c.UID,
			Name: cstr(c.Comm[:]),
			Path: cstr(c.Path[:]),
		},
	}
	if args := cstr(c.Args[:]); args != "" {
		ev.Process.Args = []string{args}
	}

	switch c.Type {
	case 0: // EVENT_PROCESS_SPAWN
		ev.Type = EventProcessSpawn
	case 1: // EVENT_PROCESS_EXIT
		ev.Type = EventProcessExit
	case 2: // EVENT_FILE_OPEN
		ev.Type = EventFileOpen
		ev.File = &FileInfo{Path: cstr(c.Path[:])}
	case 3: // EVENT_NETWORK_CONNECT
		ev.Type = EventNetworkConnect
		var srcIP, dstIP net.IP
		if c.Proto == 4 {
			srcIP = net.IP(c.SrcIP[:4])
			dstIP = net.IP(c.DstIP[:4])
		} else {
			srcIP = net.IP(c.SrcIP[:16])
			dstIP = net.IP(c.DstIP[:16])
		}
		ev.Network = &NetworkInfo{
			SrcIP:   srcIP.String(),
			SrcPort: binary.BigEndian.Uint16([]byte{byte(c.SrcPort >> 8), byte(c.SrcPort)}),
			DstIP:   dstIP.String(),
			DstPort: c.DstPort,
			Proto:    protoName(c.Proto),
		}
	default:
		return Event{}, false
	}

	return ev, true
}

func cstr(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return strings.TrimSpace(string(b[:n]))
}

func protoName(p uint8) string {
	switch p {
	case 4:
		return "tcp4"
	case 6:
		return "tcp6"
	default:
		return "unknown"
	}
}

func checkKernelVersion(major, minor int) error {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return nil // can't check; proceed optimistically
	}
	release := unix.ByteSliceToString(uts.Release[:])
	var maj, min int
	fmt.Sscanf(release, "%d.%d", &maj, &min)
	if maj < major || (maj == major && min < minor) {
		return fmt.Errorf("kernel %d.%d detected; sysai requires Linux %d.%d+ (ring buffer support)", maj, min, major, minor)
	}
	return nil
}
