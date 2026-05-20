//go:build darwin

package observer

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// esloggerEvent is the JSON shape emitted by /usr/bin/eslogger.
type esloggerEvent struct {
	Schema  int    `json:"schema_version"`
	MachTime int64 `json:"mach_time"`
	Event   struct {
		Type string `json:"type"`
		Exec *struct {
			Target struct {
				AuditToken struct {
					PID  int `json:"pid"`
					PPID int `json:"ppid"`
					UID  int `json:"euid"`
				} `json:"audit_token"`
				Executable struct {
					Path string `json:"path"`
				} `json:"executable"`
				Args []string `json:"args"`
				CWD  struct {
					Path string `json:"path"`
				} `json:"cwd"`
			} `json:"target"`
		} `json:"exec"`
		Open *struct {
			File struct {
				Path string `json:"path"`
			} `json:"file"`
			Process struct {
				AuditToken struct {
					PID  int `json:"pid"`
					PPID int `json:"ppid"`
					UID  int `json:"euid"`
				} `json:"audit_token"`
				Executable struct {
					Path string `json:"path"`
				} `json:"executable"`
			} `json:"process"`
		} `json:"open"`
	} `json:"event"`
}

// DarwinObserver uses eslogger (macOS Ventura+) to stream ES events.
// Falls back to a polling observer if eslogger is unavailable.
type DarwinObserver struct {
	cmd *exec.Cmd
	ch  chan Event
}

// New returns the platform Observer for macOS.
func New() (Observer, error) {
	path, err := exec.LookPath("eslogger")
	if err != nil {
		fmt.Fprintln(os.Stderr, "sysai: eslogger not found (requires macOS 13 Ventura+), falling back to polling observer")
		return newPollingObserver(), nil
	}
	// eslogger requires root. Re-exec the whole process under sudo so the
	// kernel observer gets full ES visibility. -E preserves env vars (API keys).
	if os.Getuid() != 0 {
		fmt.Fprintln(os.Stderr, "sysai: kernel observer requires root — re-running with sudo (your API keys are preserved)...")
		args := append([]string{"-E", os.Args[0]}, os.Args[1:]...)
		cmd := exec.Command("sudo", args...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err == nil {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "sysai: sudo failed or was cancelled, falling back to polling observer")
		return newPollingObserver(), nil
	}
	return &DarwinObserver{cmd: exec.Command(path, "exec", "open", "exit")}, nil
}

func (o *DarwinObserver) Subscribe(ctx context.Context) (<-chan Event, error) {
	stdout, err := o.cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("eslogger pipe: %w", err)
	}
	// Capture eslogger stderr to detect privilege errors.
	stderrBuf := &strings.Builder{}
	o.cmd.Stderr = stderrBuf

	if err := o.cmd.Start(); err != nil {
		return nil, fmt.Errorf("eslogger start: %w\nHint: grant Full Disk Access to Terminal in System Settings > Privacy", err)
	}

	o.ch = make(chan Event, 256)

	// Give eslogger 500ms to fail with a privilege error before starting the reader.
	firstEvent := make(chan struct{})
	go func() {
		defer close(o.ch)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		firstScan := true
		for sc.Scan() {
			if firstScan {
				close(firstEvent)
				firstScan = false
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			var raw esloggerEvent
			if err := json.Unmarshal(sc.Bytes(), &raw); err != nil {
				continue
			}
			ev, ok := parseEslogger(raw)
			if !ok {
				continue
			}
			select {
			case o.ch <- ev:
			case <-ctx.Done():
				return
			}
		}
		// If eslogger exited without producing any events, log why.
		if firstScan {
			if s := stderrBuf.String(); s != "" {
				fmt.Fprintf(os.Stderr, "sysai: eslogger failed: %s", s)
				if strings.Contains(s, "TCC") || strings.Contains(s, "Full Disk Access") || strings.Contains(s, "NOT_PERMITTED") {
					fmt.Fprintln(os.Stderr, "sysai: fix → System Settings > Privacy & Security > Full Disk Access → add your terminal app, then restart it")
				}
				fmt.Fprintln(os.Stderr, "sysai: falling back to polling observer (limited visibility)")
			}
		}
	}()

	return o.ch, nil
}

func (o *DarwinObserver) Close() error {
	if o.cmd != nil && o.cmd.Process != nil {
		return o.cmd.Process.Kill()
	}
	return nil
}

func parseEslogger(raw esloggerEvent) (Event, bool) {
	ev := Event{Timestamp: time.Now()}

	switch raw.Event.Type {
	case "exec":
		if raw.Event.Exec == nil {
			return ev, false
		}
		t := raw.Event.Exec.Target
		ev.Type = EventProcessSpawn
		ev.Process = ProcessInfo{
			PID:  uint32(t.AuditToken.PID),
			PPID: uint32(t.AuditToken.PPID),
			UID:  uint32(t.AuditToken.UID),
			Path: t.Executable.Path,
			Name: baseName(t.Executable.Path),
			Args: t.Args,
			CWD:  t.CWD.Path,
		}

	case "open":
		if raw.Event.Open == nil {
			return ev, false
		}
		p := raw.Event.Open.Process
		ev.Type = EventFileOpen
		ev.Process = ProcessInfo{
			PID:  uint32(p.AuditToken.PID),
			PPID: uint32(p.AuditToken.PPID),
			UID:  uint32(p.AuditToken.UID),
			Path: p.Executable.Path,
			Name: baseName(p.Executable.Path),
		}
		ev.File = &FileInfo{Path: raw.Event.Open.File.Path}

	default:
		return ev, false
	}

	return ev, true
}

// pollingObserver emits events by periodically sampling ps and netstat.
// Used as a fallback when eslogger is unavailable.
type pollingObserver struct {
	seen map[string]bool
}

func newPollingObserver() *pollingObserver {
	return &pollingObserver{seen: make(map[string]bool)}
}

func (o *pollingObserver) Subscribe(ctx context.Context) (<-chan Event, error) {
	ch := make(chan Event, 256)
	go func() {
		defer close(ch)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, ev := range o.pollProcesses() {
					select {
					case ch <- ev:
					case <-ctx.Done():
						return
					}
				}
				for _, ev := range o.pollNetwork() {
					select {
					case ch <- ev:
					case <-ctx.Done():
						return
					}
				}
			}
		}
	}()
	return ch, nil
}

func (o *pollingObserver) Close() error { return nil }

func (o *pollingObserver) pollProcesses() []Event {
	out, err := exec.Command("ps", "-axo", "pid,ppid,uid,comm").Output()
	if err != nil {
		return nil
	}
	var events []Event
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Scan() // skip header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		key := fields[0] + ":" + fields[3]
		if o.seen[key] {
			continue
		}
		o.seen[key] = true
		pid, _ := strconv.Atoi(fields[0])
		ppid, _ := strconv.Atoi(fields[1])
		uid, _ := strconv.Atoi(fields[2])
		events = append(events, Event{
			Timestamp: time.Now(),
			Type:      EventProcessSpawn,
			Process: ProcessInfo{
				PID:  uint32(pid),
				PPID: uint32(ppid),
				UID:  uint32(uid),
				Name: fields[3],
			},
		})
	}
	return events
}

func (o *pollingObserver) pollNetwork() []Event {
	out, err := exec.Command("netstat", "-anp", "tcp").Output()
	if err != nil {
		return nil
	}
	var events []Event
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "ESTABLISHED") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		key := "net:" + fields[3] + "->" + fields[4]
		if o.seen[key] {
			continue
		}
		o.seen[key] = true
		src := splitAddr(fields[3])
		dst := splitAddr(fields[4])
		events = append(events, Event{
			Timestamp: time.Now(),
			Type:      EventNetworkConnect,
			Network: &NetworkInfo{
				SrcIP:   src[0],
				SrcPort: parsePort(src[1]),
				DstIP:   dst[0],
				DstPort: parsePort(dst[1]),
				Proto:    "tcp",
			},
		})
	}
	return events
}

func splitAddr(addr string) [2]string {
	i := strings.LastIndex(addr, ".")
	if i < 0 {
		return [2]string{addr, "0"}
	}
	return [2]string{addr[:i], addr[i+1:]}
}

func parsePort(s string) uint16 {
	n, _ := strconv.Atoi(s)
	return uint16(n)
}

func baseName(path string) string {
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return path
	}
	return path[i+1:]
}
