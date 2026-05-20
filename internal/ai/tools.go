package ai

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Vedanshu7/llmbridge"
	"github.com/Vedanshu7/shell-gpt/internal/observer"
)

// systemTools is the fixed tool set exposed to the LLM.
var systemTools = []llmbridge.Tool{
	{
		Name:        "query_recent_events",
		Description: "Query recent kernel-level system events (process spawns, file opens, network connections). Returns a JSON array of matching events.",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"event_type": {
					Type:        "string",
					Description: "Filter by event type. Omit to return all types.",
					Enum:        []string{"process_spawn", "process_exit", "file_open", "network_connect"},
				},
				"since_minutes": {
					Type:        "integer",
					Description: "Return events from the last N minutes. Default 10.",
				},
				"filter_path": {
					Type:        "string",
					Description: "Only return events where the process path or file path contains this string.",
				},
				"filter_process": {
					Type:        "string",
					Description: "Only return events where the process name contains this string.",
				},
			},
		},
	},
	{
		Name:        "run_command",
		Description: "Execute a shell command on the system and return its stdout output. Use for system state queries (e.g. 'ps aux', 'df -h', 'ls /var/log').",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"command": {
					Type:        "string",
					Description: "The shell command to execute.",
				},
			},
			Required: []string{"command"},
		},
	},
	{
		Name:        "get_process_tree",
		Description: "Return the process ancestry chain for a given PID from observed events.",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"pid": {
					Type:        "integer",
					Description: "The process ID to look up.",
				},
			},
			Required: []string{"pid"},
		},
	},
	{
		Name:        "summarize_activity",
		Description: "Return a statistical summary of system activity in a time window: top processes, most-accessed paths, active connections.",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"since_minutes": {
					Type:        "integer",
					Description: "Summarize activity from the last N minutes. Default 10.",
				},
			},
		},
	},
}

// toolArgs parses JSON argument string from a tool call.
func toolArgs(raw string) map[string]interface{} {
	var m map[string]interface{}
	_ = json.Unmarshal([]byte(raw), &m)
	return m
}

// dispatchTool executes a tool call and returns its result as a string.
func dispatchTool(name, argsJSON string, buf *ringBuffer, shell interface{ RunCapture(string) (string, error) }) string {
	args := toolArgs(argsJSON)
	get := func(key string, def interface{}) interface{} {
		if v, ok := args[key]; ok {
			return v
		}
		return def
	}

	switch name {
	case "query_recent_events":
		minutes := int(toFloat(get("since_minutes", 10.0)))
		since := time.Now().Add(-time.Duration(minutes) * time.Minute)
		evType := toString(get("event_type", ""))
		filterPath := toString(get("filter_path", ""))
		filterProc := toString(get("filter_process", ""))

		events := buf.Query(since, evType, filterPath, filterProc)
		b, _ := json.MarshalIndent(events, "", "  ")
		return string(b)

	case "run_command":
		cmd := toString(get("command", ""))
		if cmd == "" {
			return "error: command is required"
		}
		if shell == nil {
			return "error: no shell session available"
		}
		out, err := shell.RunCapture(cmd)
		if err != nil {
			return fmt.Sprintf("%s\nerror: %v", out, err)
		}
		if len(out) > 4000 {
			out = out[:4000] + "\n... (truncated)"
		}
		return out

	case "get_process_tree":
		pid := uint32(toFloat(get("pid", 0.0)))
		chain := buf.ProcessAncestry(pid)
		b, _ := json.MarshalIndent(chain, "", "  ")
		return string(b)

	case "summarize_activity":
		minutes := int(toFloat(get("since_minutes", 10.0)))
		since := time.Now().Add(-time.Duration(minutes) * time.Minute)
		summary := buf.Summarize(since)
		b, _ := json.MarshalIndent(summary, "", "  ")
		return string(b)

	default:
		return fmt.Sprintf("error: unknown tool %q", name)
	}
}

// eventJSON is the shape returned by query_recent_events.
type eventJSON struct {
	Timestamp  string    `json:"timestamp"`
	Type       string    `json:"type"`
	PID        uint32    `json:"pid"`
	PPID       uint32    `json:"ppid"`
	UID        uint32    `json:"uid"`
	Name       string    `json:"name"`
	Path       string    `json:"path,omitempty"`
	Args       []string  `json:"args,omitempty"`
	File       *fileJSON `json:"file,omitempty"`
	Network    *netJSON  `json:"network,omitempty"`
	ReturnCode int32     `json:"return_code,omitempty"`
}

type fileJSON struct {
	Path string `json:"path"`
}

type netJSON struct {
	Src   string `json:"src"`
	Dst   string `json:"dst"`
	Proto string `json:"proto"`
}

func toEventJSON(ev observer.Event) eventJSON {
	j := eventJSON{
		Timestamp:  ev.Timestamp.Format(time.RFC3339),
		Type:       ev.Type.String(),
		PID:        ev.Process.PID,
		PPID:       ev.Process.PPID,
		UID:        ev.Process.UID,
		Name:       ev.Process.Name,
		Path:       ev.Process.Path,
		Args:       ev.Process.Args,
		ReturnCode: ev.ReturnCode,
	}
	if ev.File != nil {
		j.File = &fileJSON{Path: ev.File.Path}
	}
	if ev.Network != nil {
		j.Network = &netJSON{
			Src:   fmt.Sprintf("%s:%d", ev.Network.SrcIP, ev.Network.SrcPort),
			Dst:   fmt.Sprintf("%s:%d", ev.Network.DstIP, ev.Network.DstPort),
			Proto: ev.Network.Proto,
		}
	}
	return j
}

func toFloat(v interface{}) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	}
	return 0
}

func toString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
