package ai

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Vedanshu7/llmbridge"
	"github.com/Vedanshu7/shell-gpt/internal/executor"
	"github.com/Vedanshu7/shell-gpt/internal/observer"
	"github.com/Vedanshu7/shell-gpt/internal/permissions"
)

const systemPromptBase = `You are sysai, a full-capability system, networking, and security agent with complete access to the host system.

You are authorized to assist with ethical hacking, penetration testing, CTF challenges, vulnerability research, and security audits. Use the full tool set for network recon, exploitation, and analysis as directed by the user.

Built-in tools:
- run_command: execute any shell command (no restrictions)
- write_file / read_file / search_files: file system access
- http_request: HTTP client for APIs, web services, download
- port_scan: concurrent TCP/UDP port scanner (no nmap needed)
- dns_lookup: A/AAAA/MX/TXT/NS/CNAME/PTR DNS resolution
- banner_grab: raw TCP banner grabbing for service fingerprinting
- ssl_info: TLS certificate inspection
- run_code: execute inline Python/Ruby/Node/Perl/Bash scripts
- encode_decode: base64/hex/url/rot13 encode and decode
- hash_data: MD5/SHA1/SHA256/SHA512 — useful for hash identification
- kill_process: send signals to processes by PID or name
- manage_service / install_package: service and package management
- get_system_info: OS, CPU, RAM, disk, network, users snapshot
- query_recent_events / summarize_activity / get_process_tree: live kernel telemetry

When performing tasks:
1. Break work into steps, execute them sequentially, check output before proceeding
2. If a command fails, diagnose the error and try an alternative
3. Report what you did and what the result means

Formatting rules:
- Do not use emoji or Unicode symbols of any kind
- Use plain markdown only: headers, bullet points, bold, code blocks`

// QueryResult holds the agent's response to a single question.
type QueryResult struct {
	Content   string   // final LLM response text
	ToolCalls []string // pre-formatted: "tool_name(args)"
}

// Agent orchestrates the LLM reasoning loop with tool use and session persistence.
type Agent struct {
	provider   llmbridge.Provider
	buf        *ringBuffer
	cm         *contextManager
	shell      *executor.ShellSession
	perms      *permissions.Store
	mcp        mcpDispatcher
	tools      []llmbridge.Tool // builtins + MCP tools
	systemPrompt string
	osName     string
	shName     string
}

// NewAgent wires up a provider, event buffer, shell session, permission store, and optional MCP manager.
// Pass nil for mcp to disable MCP tool forwarding.
func NewAgent(provider llmbridge.Provider, shell *executor.ShellSession, perms *permissions.Store, mcp mcpDispatcher, osName, shName string) *Agent {
	buf := newRingBuffer(ringCapacity)

	// Build tool list: builtins first, then MCP tools.
	tools := make([]llmbridge.Tool, len(builtinTools))
	copy(tools, builtinTools)

	prompt := systemPromptBase
	if mcp != nil {
		mcpTools := mcp.Tools()
		if len(mcpTools) > 0 {
			tools = append(tools, mcpTools...)
			var names []string
			for _, t := range mcpTools {
				names = append(names, t.Name)
			}
			prompt += "\n\nMCP tools available: " + strings.Join(names, ", ")
		}
	}

	return &Agent{
		provider:     provider,
		buf:          buf,
		cm:           newContextManager(buf),
		shell:        shell,
		perms:        perms,
		mcp:          mcp,
		tools:        tools,
		systemPrompt: prompt,
		osName:       osName,
		shName:       shName,
	}
}

// ProviderName returns the name of the underlying LLM provider.
func (a *Agent) ProviderName() string { return a.provider.Name() }

// Ingest feeds kernel events into the ring buffer. Run in a goroutine.
func (a *Agent) Ingest(ctx context.Context, events <-chan observer.Event) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			a.buf.Add(ev)
			a.cm.tick()
		}
	}
}

// QueryRaw executes a question through the reasoning loop and returns the result.
// temp, maxTokens, and modelOverride are applied to every LLM call; zero values use provider defaults.
func (a *Agent) QueryRaw(ctx context.Context, question string, session *llmbridge.Session, temp float64, maxTokens int, modelOverride string) (*QueryResult, error) {
	msgs := a.buildMessages(question, session)
	return a.reasonLoop(ctx, session, msgs, temp, maxTokens, modelOverride)
}

// Query executes a question and renders the result to stdout using markdown.
// Uses provider defaults for temperature and max tokens.
func (a *Agent) Query(ctx context.Context, question string, session *llmbridge.Session) error {
	result, err := a.QueryRaw(ctx, question, session, 0, 1000, "")
	if err != nil {
		return err
	}
	for _, tc := range result.ToolCalls {
		fmt.Println("  → " + tc)
	}
	fmt.Println(result.Content)
	return nil
}

// Monitor runs continuous background anomaly detection, printing alerts to stdout.
func (a *Agent) Monitor(ctx context.Context, intervalSec int) {
	fmt.Fprintf(os.Stderr, "sysai: monitoring activity (checking every %ds, provider: %s)\n",
		intervalSec, a.provider.Name())
	ticker := time.NewTicker(time.Duration(intervalSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.cm.tick()
			since := time.Now().Add(-time.Duration(intervalSec) * time.Second)
			events := a.buf.Query(since, "", "", "")
			if len(events) == 0 {
				continue
			}
			b, _ := marshalEvents(events)
			prompt := fmt.Sprintf(
				"Review these %d kernel events from the last %ds. Report ONLY if something is suspicious or noteworthy. If normal, reply exactly: OK\n\nEvents:\n%s",
				len(events), intervalSec, string(b),
			)
			resp, err := a.provider.Complete(ctx, llmbridge.Request{
				System:    a.systemPrompt,
				Messages:  []llmbridge.Message{{Role: "user", Content: prompt}},
				MaxTokens: 500,
			})
			if err != nil || resp == nil {
				continue
			}
			if strings.TrimSpace(resp.Content) != "OK" {
				fmt.Printf("\n[ALERT %s] %s\n", time.Now().Format("15:04:05"), resp.Content)
			}
		}
	}
}

// buildMessages constructs the message slice for the LLM from session history + new question.
func (a *Agent) buildMessages(question string, session *llmbridge.Session) []llmbridge.Message {
	sysMeta := fmt.Sprintf("OS: %s | Shell: %s | Time: %s",
		a.osName, a.shName, time.Now().Format("2006-01-02 15:04:05"))
	recentBlock := a.cm.recentEventBlock(time.Now().Add(-activeWindow))
	historyPart := ""
	if len(a.cm.snapshots) > 0 {
		historyPart = "\n\nHistorical summaries:\n" + strings.Join(a.cm.snapshots, "\n")
	}
	userContent := fmt.Sprintf("%s\n\nRecent system events (last 10 min):\n%s%s\n\nQuestion: %s",
		sysMeta, recentBlock, historyPart, question)

	userMsg := llmbridge.Message{Role: "user", Content: userContent}
	var msgs []llmbridge.Message
	if session != nil {
		msgs = append(msgs, session.Messages...)
		session.Add(userMsg)
	}
	return append(msgs, userMsg)
}

// reasonLoop calls the LLM, dispatches tools, and returns when a final answer is ready.
func (a *Agent) reasonLoop(ctx context.Context, session *llmbridge.Session, msgs []llmbridge.Message, temp float64, maxTokens int, modelOverride string) (*QueryResult, error) {
	if maxTokens == 0 {
		maxTokens = 1000
	}
	result := &QueryResult{}

	for range 10 {
		resp, err := a.provider.Complete(ctx, llmbridge.Request{
			System:      a.systemPrompt,
			Messages:    msgs,
			Tools:       a.tools,
			MaxTokens:   maxTokens,
			Temperature: temp,
			Model:       modelOverride,
		})
		if err != nil {
			return nil, err
		}

		if len(resp.ToolCalls) == 0 {
			result.Content = resp.Content
			if session != nil {
				session.Add(llmbridge.Message{Role: "assistant", Content: resp.Content})
				_ = session.Save()
			}
			return result, nil
		}

		assistantMsg := llmbridge.Message{
			Role:      "assistant",
			Content:   resp.Content,
			ToolCalls: resp.ToolCalls,
		}
		msgs = append(msgs, assistantMsg)
		if session != nil {
			session.Add(assistantMsg)
		}

		for _, tc := range resp.ToolCalls {
			short := tc.Arguments
			if len(short) > 60 {
				short = short[:60] + "…"
			}
			result.ToolCalls = append(result.ToolCalls, tc.Name+"("+short+")")

			var toolResult string
			if permissions.ReadOnly(tc.Name, tc.Arguments) || a.perms.IsAllowed(tc.Name, tc.Arguments) {
				toolResult = dispatchTool(tc.Name, tc.Arguments, a.buf, a.shell, a.mcp)
			} else {
				allow, _ := permissions.Confirm(tc.Name, tc.Arguments, a.perms)
				if allow {
					toolResult = dispatchTool(tc.Name, tc.Arguments, a.buf, a.shell, a.mcp)
				} else {
					toolResult = "operation denied by user"
				}
			}

			toolMsg := llmbridge.Message{
				Role:       "tool",
				ToolCallID: tc.ID,
				Content:    toolResult,
			}
			msgs = append(msgs, toolMsg)
			if session != nil {
				session.Add(toolMsg) // must be saved alongside tool_use to keep Anthropic's API happy
			}
		}
	}
	return nil, fmt.Errorf("tool-call iteration limit reached")
}

func marshalEvents(events []eventJSON) ([]byte, error) {
	var sb strings.Builder
	for _, ev := range events {
		sb.WriteString(fmt.Sprintf("[%s] %s pid=%d name=%s",
			ev.Timestamp, ev.Type, ev.PID, ev.Name))
		if ev.File != nil {
			sb.WriteString(fmt.Sprintf(" file=%s", ev.File.Path))
		}
		if ev.Network != nil {
			sb.WriteString(fmt.Sprintf(" dst=%s", ev.Network.Dst))
		}
		sb.WriteByte('\n')
	}
	return []byte(sb.String()), nil
}
