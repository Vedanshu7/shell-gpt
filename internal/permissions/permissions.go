package permissions

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Store holds always-allow patterns per tool, persisted to disk.
// Patterns use prefix matching against the raw args JSON string.
// Edit ~/.config/shell-gpt/permissions.json to add broader patterns manually.
type Store struct {
	path    string
	Allowed map[string][]string `json:"allowed"` // tool -> []argsPrefix
}

func configPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "shell-gpt", "permissions.json")
}

// Load reads the permissions file from disk. Returns an empty store on first run.
func Load() (*Store, error) {
	p := configPath()
	s := &Store{path: p, Allowed: make(map[string][]string)}
	data, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return s, err
	}
	s.path = p
	return s, nil
}

// Save writes the store to disk.
func (s *Store) Save() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, data, 0600)
}

// IsAllowed returns true if the tool+args matches any stored always-allow pattern.
func (s *Store) IsAllowed(tool, args string) bool {
	for _, pattern := range s.Allowed[tool] {
		if strings.HasPrefix(args, pattern) {
			return true
		}
	}
	return false
}

// Allow saves an always-allow pattern for tool and persists it.
func (s *Store) Allow(tool, pattern string) error {
	s.Allowed[tool] = append(s.Allowed[tool], pattern)
	return s.Save()
}

// ReadOnly reports whether a tool call is inherently safe and needs no prompt.
func ReadOnly(tool, argsJSON string) bool {
	switch tool {
	// Kernel telemetry — observe only, never writes
	case "query_recent_events", "summarize_activity", "get_process_tree":
		return true
	// Pure read / computation — no side effects
	case "read_file", "search_files", "encode_decode", "hash_data", "get_system_info":
		return true
	// Network recon — touches external hosts but causes no writes; prompt once via IsAllowed
	case "port_scan", "banner_grab", "ssl_info", "dns_lookup":
		return true
	case "http_request":
		// GET and HEAD are side-effect-free.
		var a map[string]interface{}
		_ = json.Unmarshal([]byte(argsJSON), &a)
		m, _ := a["method"].(string)
		return m == "GET" || m == "HEAD" || m == ""
	}
	return false
}

// Describe returns a human-readable one-liner for a tool call.
func Describe(tool, argsJSON string) string {
	var a map[string]interface{}
	_ = json.Unmarshal([]byte(argsJSON), &a)

	switch tool {
	case "run_command":
		if cmd, ok := a["command"].(string); ok {
			return cmd
		}
	case "write_file":
		path, _ := a["path"].(string)
		content, _ := a["content"].(string)
		preview := content
		if len(preview) > 60 {
			preview = preview[:60] + "…"
		}
		preview = strings.ReplaceAll(preview, "\n", "↵")
		return fmt.Sprintf("path=%s  content=%q", path, preview)
	case "http_request":
		method, _ := a["method"].(string)
		url, _ := a["url"].(string)
		return fmt.Sprintf("%s %s", method, url)
	case "manage_service":
		action, _ := a["action"].(string)
		svc, _ := a["service"].(string)
		return fmt.Sprintf("%s %s", action, svc)
	case "install_package":
		pkg, _ := a["package"].(string)
		mgr, _ := a["manager"].(string)
		if mgr != "" {
			return fmt.Sprintf("%s  (via %s)", pkg, mgr)
		}
		return pkg
	}
	return argsJSON
}

// alwaysPattern returns the string to save when the user picks "always allow".
// For run_command it saves just the first word (the program name) so future
// invocations of the same binary are also allowed. For other tools it saves
// the full args JSON for an exact match.
func AlwaysPattern(tool, argsJSON string) string {
	if tool == "run_command" {
		var a map[string]interface{}
		_ = json.Unmarshal([]byte(argsJSON), &a)
		if cmd, ok := a["command"].(string); ok {
			// e.g. "ps aux | grep foo" → pattern prefix {"command":"ps"
			firstWord := strings.Fields(cmd)[0]
			// Rebuild enough of the JSON prefix to be unambiguous.
			prefix, _ := json.Marshal(map[string]string{"command": firstWord})
			// Trim the closing } so it becomes a prefix, e.g. {"command":"ps"
			return strings.TrimSuffix(string(prefix), "}") // prefix-match
		}
	}
	return argsJSON
}

// Confirm prints a permission prompt to the terminal and reads the user's choice.
// Returns (allow bool). If always is true, the caller should persist the pattern.
func Confirm(tool, argsJSON string, store *Store) (allow bool, always bool) {
	desc := Describe(tool, argsJSON)
	fmt.Fprintf(os.Stderr, "\nsysai wants to run: \033[1m%s\033[0m\n", tool)
	fmt.Fprintf(os.Stderr, "   %s\n\n", desc)
	fmt.Fprintf(os.Stderr, "[y] Allow once   [a] Always allow   [n] Deny  > ")

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		switch strings.ToLower(strings.TrimSpace(scanner.Text())) {
		case "y", "yes":
			fmt.Fprintln(os.Stderr, "")
			return true, false
		case "a":
			pattern := AlwaysPattern(tool, argsJSON)
			if err := store.Allow(tool, pattern); err != nil {
				fmt.Fprintf(os.Stderr, "warning: could not save permission: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "saved to %s\n\n", store.path)
			}
			return true, true
		case "n", "no", "":
			fmt.Fprintln(os.Stderr, "denied\n")
			return false, false
		default:
			fmt.Fprintf(os.Stderr, "[y] Allow once   [a] Always allow   [n] Deny  > ")
		}
	}
	// EOF / non-interactive — deny by default.
	return false, false
}
