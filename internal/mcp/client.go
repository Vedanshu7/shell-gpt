// Package mcp implements a minimal MCP (Model Context Protocol) client.
// It supports the stdio transport only: each server is launched as a child
// process and communicated with over its stdin/stdout using JSON-RPC 2.0.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"sync/atomic"

	"github.com/Vedanshu7/llmbridge"
	"github.com/Vedanshu7/llmbridge/toolbuilder"
)

// rpcMsg is the envelope for all JSON-RPC 2.0 messages.
type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Client is a single MCP server connection (stdio transport).
type Client struct {
	name   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	scanner *bufio.Scanner
	nextID atomic.Int64
}

// NewClient launches the MCP server process and returns a ready Client.
func NewClient(name, command string, args []string, env []string) (*Client, error) {
	cmd := exec.Command(command, args...)
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp %s: stdin pipe: %w", name, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp %s: stdout pipe: %w", name, err)
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("mcp %s: start %q: %w", name, command, err)
	}

	c := &Client{
		name:    name,
		cmd:     cmd,
		stdin:   stdin,
		scanner: bufio.NewScanner(stdout),
	}
	c.scanner.Buffer(make([]byte, 1<<20), 1<<20) // 1 MB line buffer
	return c, nil
}

// Initialize performs the MCP handshake.
func (c *Client) Initialize() error {
	initParams, _ := json.Marshal(map[string]interface{}{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]interface{}{},
		"clientInfo":      map[string]string{"name": "sysai", "version": "1.0"},
	})
	resp, err := c.call("initialize", initParams)
	if err != nil {
		return fmt.Errorf("mcp %s: initialize: %w", c.name, err)
	}
	_ = resp // server capabilities — not needed for basic tool use

	// Send the required initialized notification (no response expected).
	return c.notify("notifications/initialized", nil)
}

// ListTools fetches the tool list from the server and converts to llmbridge.Tool slice.
func (c *Client) ListTools() ([]llmbridge.Tool, error) {
	raw, err := c.call("tools/list", json.RawMessage(`{}`))
	if err != nil {
		return nil, fmt.Errorf("mcp %s: tools/list: %w", c.name, err)
	}

	var result struct {
		Tools []mcpTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("mcp %s: parse tools: %w", c.name, err)
	}

	tools := make([]llmbridge.Tool, 0, len(result.Tools))
	for _, t := range result.Tools {
		tools = append(tools, convertTool(t))
	}
	return tools, nil
}

// CallTool invokes a tool by name with a JSON arguments string and returns the text output.
func (c *Client) CallTool(name, argsJSON string) (string, error) {
	var argsRaw json.RawMessage
	if argsJSON == "" || argsJSON == "null" {
		argsRaw = json.RawMessage(`{}`)
	} else {
		argsRaw = json.RawMessage(argsJSON)
	}

	params, _ := json.Marshal(map[string]interface{}{
		"name":      name,
		"arguments": argsRaw,
	})

	raw, err := c.call("tools/call", params)
	if err != nil {
		return "", fmt.Errorf("mcp %s: tools/call %s: %w", c.name, name, err)
	}

	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return string(raw), nil // return raw if we can't parse
	}

	var out string
	for _, c := range result.Content {
		if c.Type == "text" {
			out += c.Text
		}
	}
	if result.IsError {
		return out, fmt.Errorf("tool error: %s", out)
	}
	return out, nil
}

// Close shuts down the MCP server process.
func (c *Client) Close() {
	_ = c.stdin.Close()
	_ = c.cmd.Process.Kill()
	_ = c.cmd.Wait()
}

// call sends a JSON-RPC request and returns the result bytes.
func (c *Client) call(method string, params json.RawMessage) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	msg := rpcMsg{
		JSONRPC: "2.0",
		ID:      &id,
		Method:  method,
		Params:  params,
	}
	if err := c.send(msg); err != nil {
		return nil, err
	}
	return c.recv(id)
}

// notify sends a JSON-RPC notification (no ID, no response expected).
func (c *Client) notify(method string, params json.RawMessage) error {
	msg := rpcMsg{JSONRPC: "2.0", Method: method, Params: params}
	return c.send(msg)
}

func (c *Client) send(msg rpcMsg) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.stdin, "%s\n", data)
	return err
}

func (c *Client) recv(wantID int64) (json.RawMessage, error) {
	for c.scanner.Scan() {
		line := c.scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg rpcMsg
		if err := json.Unmarshal(line, &msg); err != nil {
			continue // skip malformed lines (e.g. server startup logs)
		}
		if msg.Method != "" && msg.ID == nil {
			continue // notification from server — ignore
		}
		if msg.ID == nil || *msg.ID != wantID {
			continue // response for a different request — skip
		}
		if msg.Error != nil {
			return nil, fmt.Errorf("rpc error %d: %s", msg.Error.Code, msg.Error.Message)
		}
		return msg.Result, nil
	}
	if err := c.scanner.Err(); err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return nil, fmt.Errorf("server closed connection")
}

// mcpTool is the wire format for a tool returned by tools/list.
type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// convertTool maps an MCP tool schema to an llmbridge.Tool.
func convertTool(t mcpTool) llmbridge.Tool {
	b := toolbuilder.New(t.Name).Desc(t.Description)

	var schema struct {
		Properties map[string]struct {
			Type        string   `json:"type"`
			Description string   `json:"description"`
			Enum        []string `json:"enum"`
		} `json:"properties"`
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(t.InputSchema, &schema); err == nil {
		// Preserve insertion order: required params first, then the rest.
		reqSet := make(map[string]bool, len(schema.Required))
		for _, r := range schema.Required {
			reqSet[r] = true
		}
		for _, name := range schema.Required {
			if p, ok := schema.Properties[name]; ok {
				b = b.Param(name, p.Type, p.Description)
				if len(p.Enum) > 0 {
					b = b.Enum(name, p.Enum...)
				}
			}
		}
		for name, p := range schema.Properties {
			if reqSet[name] {
				continue
			}
			b = b.Param(name, p.Type, p.Description)
			if len(p.Enum) > 0 {
				b = b.Enum(name, p.Enum...)
			}
		}
		if len(schema.Required) > 0 {
			b = b.Required(schema.Required...)
		}
	}
	return b.Build()
}
