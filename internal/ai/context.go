package ai

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Vedanshu7/shell-gpt/internal/observer"
)

const (
	ringCapacity  = 36000          // ~1 hour at 10 events/sec
	activeWindow  = 10 * time.Minute
	summaryWindow = 10 * time.Minute
	maxTokensBudget = 80000
)

// ringBuffer is a thread-safe circular event buffer.
type ringBuffer struct {
	mu     sync.RWMutex
	buf    []observer.Event
	head   int
	count  int
	cap    int
}

func newRingBuffer(capacity int) *ringBuffer {
	return &ringBuffer{buf: make([]observer.Event, capacity), cap: capacity}
}

// Add inserts an event into the ring.
func (r *ringBuffer) Add(ev observer.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.head] = ev
	r.head = (r.head + 1) % r.cap
	if r.count < r.cap {
		r.count++
	}
}

// All returns all stored events in chronological order.
func (r *ringBuffer) All() []observer.Event {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.count == 0 {
		return nil
	}
	out := make([]observer.Event, r.count)
	start := (r.head - r.count + r.cap) % r.cap
	for i := range r.count {
		out[i] = r.buf[(start+i)%r.cap]
	}
	return out
}

// Query returns events since the given time, optionally filtered.
func (r *ringBuffer) Query(since time.Time, evType, filterPath, filterProc string) []eventJSON {
	events := r.All()
	var out []eventJSON
	for _, ev := range events {
		if ev.Timestamp.Before(since) {
			continue
		}
		if evType != "" && ev.Type.String() != evType {
			continue
		}
		if filterPath != "" {
			path := ev.Process.Path
			if ev.File != nil {
				path = ev.File.Path
			}
			if !strings.Contains(path, filterPath) {
				continue
			}
		}
		if filterProc != "" && !strings.Contains(ev.Process.Name, filterProc) {
			continue
		}
		out = append(out, toEventJSON(ev))
	}
	return out
}

// ProcessAncestry returns the process chain leading to pid.
func (r *ringBuffer) ProcessAncestry(pid uint32) []eventJSON {
	events := r.All()
	seen := map[uint32]bool{pid: true}
	var chain []eventJSON

	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if ev.Type != observer.EventProcessSpawn {
			continue
		}
		if seen[ev.Process.PID] {
			chain = append([]eventJSON{toEventJSON(ev)}, chain...)
			seen[ev.Process.PPID] = true
		}
	}
	return chain
}

// activitySummary is the shape returned by summarize_activity.
type activitySummary struct {
	Window          string            `json:"window"`
	TotalEvents     int               `json:"total_events"`
	ProcessSpawns   int               `json:"process_spawns"`
	FileOpens       int               `json:"file_opens"`
	NetworkConnects int               `json:"network_connects"`
	TopProcesses    []nameCount       `json:"top_processes"`
	TopPaths        []nameCount       `json:"top_paths"`
	Connections     []string          `json:"connections"`
}

type nameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Summarize produces a statistical summary of events since the given time.
func (r *ringBuffer) Summarize(since time.Time) activitySummary {
	events := r.All()
	procs := map[string]int{}
	paths := map[string]int{}
	var conns []string
	summary := activitySummary{
		Window: fmt.Sprintf("last %.0f minutes", time.Since(since).Minutes()),
	}

	for _, ev := range events {
		if ev.Timestamp.Before(since) {
			continue
		}
		summary.TotalEvents++
		switch ev.Type {
		case observer.EventProcessSpawn:
			summary.ProcessSpawns++
			if ev.Process.Name != "" {
				procs[ev.Process.Name]++
			}
		case observer.EventFileOpen:
			summary.FileOpens++
			if ev.File != nil {
				paths[ev.File.Path]++
			}
		case observer.EventNetworkConnect:
			summary.NetworkConnects++
			if ev.Network != nil {
				conns = append(conns, fmt.Sprintf("%s:%d->%s:%d",
					ev.Network.SrcIP, ev.Network.SrcPort,
					ev.Network.DstIP, ev.Network.DstPort))
			}
		}
	}

	summary.TopProcesses = topN(procs, 10)
	summary.TopPaths = topN(paths, 10)
	if len(conns) > 20 {
		conns = conns[:20]
	}
	summary.Connections = conns
	return summary
}

func topN(m map[string]int, n int) []nameCount {
	result := make([]nameCount, 0, len(m))
	for k, v := range m {
		result = append(result, nameCount{Name: k, Count: v})
	}
	// Simple insertion sort for small N.
	for i := 1; i < len(result); i++ {
		for j := i; j > 0 && result[j].Count > result[j-1].Count; j-- {
			result[j], result[j-1] = result[j-1], result[j]
		}
	}
	if len(result) > n {
		result = result[:n]
	}
	return result
}

// contextManager builds the LLM prompt messages from recent events.
type contextManager struct {
	buf          *ringBuffer
	snapshots    []string // periodic summaries of older windows
	lastSnapshot time.Time
}

func newContextManager(buf *ringBuffer) *contextManager {
	return &contextManager{buf: buf, lastSnapshot: time.Now()}
}

// tick snapshots the active window if it has aged past summaryWindow.
func (cm *contextManager) tick() {
	if time.Since(cm.lastSnapshot) < summaryWindow {
		return
	}
	since := cm.lastSnapshot.Add(-summaryWindow)
	s := cm.buf.Summarize(since)
	snap := fmt.Sprintf("[%s snapshot] spawns=%d files=%d network=%d top_procs=%v",
		cm.lastSnapshot.Format("15:04"),
		s.ProcessSpawns, s.FileOpens, s.NetworkConnects,
		namesOnly(s.TopProcesses))
	cm.snapshots = append(cm.snapshots, snap)
	if len(cm.snapshots) > 12 { // keep 2 hours of summaries
		cm.snapshots = cm.snapshots[1:]
	}
	cm.lastSnapshot = time.Now()
}

// recentEventBlock formats the last N minutes of events as a compact text block.
func (cm *contextManager) recentEventBlock(since time.Time) string {
	events := cm.buf.Query(since, "", "", "")
	if len(events) == 0 {
		return "(no events in active window)"
	}
	var sb strings.Builder
	for _, ev := range events {
		switch ev.Type {
		case "process_spawn":
			fmt.Fprintf(&sb, "[%s] SPAWN pid=%d name=%s\n", ev.Timestamp[:19], ev.PID, ev.Name)
		case "file_open":
			path := ""
			if ev.File != nil {
				path = ev.File.Path
			}
			fmt.Fprintf(&sb, "[%s] OPEN  pid=%d name=%s path=%s\n", ev.Timestamp[:19], ev.PID, ev.Name, path)
		case "network_connect":
			dst := ""
			if ev.Network != nil {
				dst = ev.Network.Dst
			}
			fmt.Fprintf(&sb, "[%s] NET   pid=%d name=%s dst=%s\n", ev.Timestamp[:19], ev.PID, ev.Name, dst)
		}
	}
	return sb.String()
}

func namesOnly(nc []nameCount) []string {
	out := make([]string, len(nc))
	for i, v := range nc {
		out[i] = v.Name
	}
	return out
}
