package observer

import (
	"context"
	"time"
)

// EventType classifies a kernel-level system event.
type EventType int

const (
	EventProcessSpawn   EventType = iota
	EventProcessExit
	EventFileOpen
	EventNetworkConnect
)

func (t EventType) String() string {
	switch t {
	case EventProcessSpawn:
		return "process_spawn"
	case EventProcessExit:
		return "process_exit"
	case EventFileOpen:
		return "file_open"
	case EventNetworkConnect:
		return "network_connect"
	default:
		return "unknown"
	}
}

// ProcessInfo holds identity and invocation details for a process.
type ProcessInfo struct {
	PID  uint32
	PPID uint32
	UID  uint32
	Name string
	Path string
	Args []string
	CWD  string
}

// FileInfo holds context for a file-open event.
type FileInfo struct {
	Path  string
	Flags uint32
}

// NetworkInfo holds context for a network-connect event.
type NetworkInfo struct {
	SrcIP   string
	SrcPort uint16
	DstIP   string
	DstPort uint16
	Proto   string
}

// Event is a normalized kernel event emitted by any Observer backend.
type Event struct {
	Timestamp  time.Time
	Type       EventType
	Process    ProcessInfo
	File       *FileInfo
	Network    *NetworkInfo
	ReturnCode int32
}

// Observer is the interface every platform backend must implement.
type Observer interface {
	// Subscribe returns a channel that emits events until ctx is cancelled.
	Subscribe(ctx context.Context) (<-chan Event, error)
	Close() error
}
