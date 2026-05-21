package ai

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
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
		Description: "Execute any shell command on the system and return its stdout output. Use for reading system state, writing files, managing processes, configuring networking, installing software, or any other task that can be expressed as a shell command.",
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
		Name:        "write_file",
		Description: "Write text content to a file. Creates the file if it does not exist, overwrites it by default. Use for creating config files, scripts, cron jobs, etc.",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"path": {
					Type:        "string",
					Description: "Absolute or relative path of the file to write.",
				},
				"content": {
					Type:        "string",
					Description: "Text content to write.",
				},
				"append": {
					Type:        "boolean",
					Description: "If true, append to the file instead of overwriting it.",
				},
			},
			Required: []string{"path", "content"},
		},
	},
	{
		Name:        "http_request",
		Description: "Make an HTTP request and return the response status code and body. Use for calling REST APIs, checking service endpoints, downloading data, or testing connectivity.",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"method": {
					Type:        "string",
					Description: "HTTP method.",
					Enum:        []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"},
				},
				"url": {
					Type:        "string",
					Description: "The full URL to request.",
				},
				"body": {
					Type:        "string",
					Description: "Request body for POST/PUT/PATCH requests.",
				},
				"headers": {
					Type:        "string",
					Description: "Extra request headers, one per line in 'Name: Value' format.",
				},
			},
			Required: []string{"method", "url"},
		},
	},
	{
		Name:        "manage_service",
		Description: "Start, stop, restart, or check the status of a system service. Uses systemctl on Linux, brew services / launchctl on macOS.",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"action": {
					Type:        "string",
					Description: "Action to perform.",
					Enum:        []string{"start", "stop", "restart", "status", "enable", "disable"},
				},
				"service": {
					Type:        "string",
					Description: "Service name (e.g. 'nginx', 'postgresql', 'redis').",
				},
			},
			Required: []string{"action", "service"},
		},
	},
	{
		Name:        "install_package",
		Description: "Install a software package using the system package manager. Auto-detects brew (macOS) or apt (Linux) when manager is omitted.",
		Parameters: llmbridge.Schema{
			Type: "object",
			Properties: map[string]llmbridge.Property{
				"package": {
					Type:        "string",
					Description: "Package name to install.",
				},
				"manager": {
					Type:        "string",
					Description: "Package manager to use. Omit to auto-detect.",
					Enum:        []string{"brew", "apt", "yum", "dnf", "pip", "pip3", "npm", "cargo"},
				},
			},
			Required: []string{"package"},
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

	case "write_file":
		path := toString(get("path", ""))
		content := toString(get("content", ""))
		if path == "" {
			return "error: path is required"
		}
		flag := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		if ab, ok := args["append"].(bool); ok && ab {
			flag = os.O_WRONLY | os.O_CREATE | os.O_APPEND
		}
		f, err := os.OpenFile(path, flag, 0644)
		if err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		defer f.Close()
		if _, err := f.WriteString(content); err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		return fmt.Sprintf("wrote %d bytes to %s", len(content), path)

	case "http_request":
		method := toString(get("method", "GET"))
		url := toString(get("url", ""))
		body := toString(get("body", ""))
		headers := toString(get("headers", ""))
		if url == "" {
			return "error: url is required"
		}
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, url, bodyReader)
		if err != nil {
			return fmt.Sprintf("error building request: %v", err)
		}
		for _, line := range strings.Split(headers, "\n") {
			if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
				req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
		}
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		out := fmt.Sprintf("HTTP %d %s\n%s", resp.StatusCode, resp.Status, string(respBody))
		if len(out) > 4000 {
			out = out[:4000] + "\n... (truncated)"
		}
		return out

	case "manage_service":
		action := toString(get("action", ""))
		service := toString(get("service", ""))
		if action == "" || service == "" {
			return "error: action and service are required"
		}
		if shell == nil {
			return "error: no shell session available"
		}
		var cmd string
		if runtime.GOOS == "darwin" {
			cmd = fmt.Sprintf("brew services %s %s 2>/dev/null || launchctl %s gui/$(id -u) %s", action, service, action, service)
		} else {
			cmd = fmt.Sprintf("systemctl %s %s", action, service)
		}
		out, err := shell.RunCapture(cmd)
		if err != nil {
			return fmt.Sprintf("%s\nerror: %v", out, err)
		}
		return out

	case "install_package":
		pkg := toString(get("package", ""))
		mgr := toString(get("manager", ""))
		if pkg == "" {
			return "error: package is required"
		}
		if mgr == "" {
			if runtime.GOOS == "darwin" {
				mgr = "brew"
			} else {
				mgr = "apt"
			}
		}
		if shell == nil {
			return "error: no shell session available"
		}
		var cmd string
		switch mgr {
		case "brew":
			cmd = fmt.Sprintf("brew install %s", pkg)
		case "apt":
			cmd = fmt.Sprintf("apt-get install -y %s", pkg)
		case "yum":
			cmd = fmt.Sprintf("yum install -y %s", pkg)
		case "dnf":
			cmd = fmt.Sprintf("dnf install -y %s", pkg)
		case "pip", "pip3":
			cmd = fmt.Sprintf("%s install %s", mgr, pkg)
		case "npm":
			cmd = fmt.Sprintf("npm install -g %s", pkg)
		case "cargo":
			cmd = fmt.Sprintf("cargo install %s", pkg)
		default:
			return fmt.Sprintf("error: unknown package manager %q", mgr)
		}
		out, err := shell.RunCapture(cmd)
		if err != nil {
			return fmt.Sprintf("%s\nerror: %v", out, err)
		}
		return out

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
