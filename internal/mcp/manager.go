package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Vedanshu7/llmbridge"
)

// ServerConfig is one entry in mcp.json.
type ServerConfig struct {
	Name    string            `json:"name"`
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
}

// Config is the top-level mcp.json structure.
type Config struct {
	Servers []ServerConfig `json:"servers"`
}

// Manager holds all live MCP clients and knows which tool belongs to which server.
type Manager struct {
	clients   map[string]*Client   // server name → client
	toolOwner map[string]string    // tool name → server name
	tools     []llmbridge.Tool
}

// configPath returns ~/.config/shell-gpt/mcp.json.
func configPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "shell-gpt", "mcp.json")
}

// LoadManager reads mcp.json, starts all servers, and fetches their tool lists.
// If the config file does not exist, an empty (no-op) Manager is returned.
func LoadManager() (*Manager, error) {
	m := &Manager{
		clients:   make(map[string]*Client),
		toolOwner: make(map[string]string),
	}

	data, err := os.ReadFile(configPath())
	if os.IsNotExist(err) {
		return m, nil
	}
	if err != nil {
		return m, fmt.Errorf("mcp: read config: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return m, fmt.Errorf("mcp: parse config: %w", err)
	}

	for _, srv := range cfg.Servers {
		if srv.Name == "" || srv.Command == "" {
			continue
		}
		env := make([]string, 0, len(srv.Env))
		for k, v := range srv.Env {
			env = append(env, k+"="+v)
		}

		client, err := NewClient(srv.Name, srv.Command, srv.Args, env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp: skip server %q: %v\n", srv.Name, err)
			continue
		}
		if err := client.Initialize(); err != nil {
			fmt.Fprintf(os.Stderr, "mcp: skip server %q: %v\n", srv.Name, err)
			client.Close()
			continue
		}

		tools, err := client.ListTools()
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp: server %q: list tools: %v\n", srv.Name, err)
			client.Close()
			continue
		}

		m.clients[srv.Name] = client
		for _, t := range tools {
			m.toolOwner[t.Name] = srv.Name
			m.tools = append(m.tools, t)
		}
		fmt.Fprintf(os.Stderr, "mcp: server %q connected (%d tools)\n", srv.Name, len(tools))
	}
	return m, nil
}

// Tools returns all tools exposed by connected MCP servers.
func (m *Manager) Tools() []llmbridge.Tool {
	return m.tools
}

// Dispatch routes a tool call to the owning MCP server.
// Returns (result, true) if the tool is owned by an MCP server, ("", false) otherwise.
func (m *Manager) Dispatch(name, argsJSON string) (string, bool) {
	serverName, ok := m.toolOwner[name]
	if !ok {
		return "", false
	}
	client, ok := m.clients[serverName]
	if !ok {
		return "error: mcp server not connected", true
	}
	result, err := client.CallTool(name, argsJSON)
	if err != nil {
		return fmt.Sprintf("error: %v", err), true
	}
	return result, true
}

// Close shuts down all MCP server processes.
func (m *Manager) Close() {
	for _, c := range m.clients {
		c.Close()
	}
}
