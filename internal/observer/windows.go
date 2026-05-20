//go:build windows

// Package observer provides a Windows system event observer using PowerShell.
// A native ETW implementation via golang.org/x/sys/windows can replace this
// once the polling approach is validated end-to-end.
package observer

import (
	"bufio"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"
)

// psProcessEvent is the shape of Get-Process -IncludeUserName | ConvertTo-Json output.
type psProcessEvent struct {
	Id          int    `json:"Id"`
	Name        string `json:"Name"`
	Path        string `json:"Path"`
	CPU         float64
}

// WindowsObserver polls system state via PowerShell.
// A native ETW subscriber can replace Subscribe() without changing the interface.
type WindowsObserver struct {
	seen map[int]bool
}

// New returns the platform Observer for Windows.
func New() (Observer, error) {
	return &WindowsObserver{seen: make(map[int]bool)}, nil
}

func (o *WindowsObserver) Subscribe(ctx context.Context) (<-chan Event, error) {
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

func (o *WindowsObserver) Close() error { return nil }

func (o *WindowsObserver) pollProcesses() []Event {
	// PowerShell: list processes as JSON, one object per line.
	script := `Get-Process | Select-Object Id,Name,Path | ConvertTo-Json -Compress`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return nil
	}

	// Handle both single object and array output.
	raw := strings.TrimSpace(string(out))
	if !strings.HasPrefix(raw, "[") {
		raw = "[" + raw + "]"
	}

	var procs []psProcessEvent
	if err := json.Unmarshal([]byte(raw), &procs); err != nil {
		return nil
	}

	var events []Event
	for _, p := range procs {
		if o.seen[p.Id] {
			continue
		}
		o.seen[p.Id] = true
		events = append(events, Event{
			Timestamp: time.Now(),
			Type:      EventProcessSpawn,
			Process: ProcessInfo{
				PID:  uint32(p.Id),
				Name: p.Name,
				Path: p.Path,
			},
		})
	}
	return events
}

func (o *WindowsObserver) pollNetwork() []Event {
	script := `Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort | ConvertTo-Json -Compress`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return nil
	}

	type conn struct {
		LocalAddress  string `json:"LocalAddress"`
		LocalPort     int    `json:"LocalPort"`
		RemoteAddress string `json:"RemoteAddress"`
		RemotePort    int    `json:"RemotePort"`
	}

	raw := strings.TrimSpace(string(out))
	if !strings.HasPrefix(raw, "[") {
		raw = "[" + raw + "]"
	}

	var conns []conn
	if err := json.Unmarshal([]byte(raw), &conns); err != nil {
		return nil
	}

	var events []Event
	for _, c := range conns {
		events = append(events, Event{
			Timestamp: time.Now(),
			Type:      EventNetworkConnect,
			Network: &NetworkInfo{
				SrcIP:   c.LocalAddress,
				SrcPort: uint16(c.LocalPort),
				DstIP:   c.RemoteAddress,
				DstPort: uint16(c.RemotePort),
				Proto:    "tcp",
			},
		})
	}
	return events
}

// parseLine is used if consuming line-by-line output (reserved for ETW path).
func parseLine(line string) (Event, bool) {
	_ = bufio.NewScanner(strings.NewReader(line))
	return Event{}, false
}
