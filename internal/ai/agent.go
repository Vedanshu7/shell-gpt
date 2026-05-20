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
)

const systemPrompt = `You are sysai, a system analysis agent with access to live kernel-level OS telemetry.
You can query kernel events (process spawns, file opens, network connections), run shell commands,
and reason about system security and performance.

When the user asks you to perform a task that requires running commands:
1. Use run_command to execute each command individually
2. Check the output before proceeding to the next step
3. Report what you did and what the output means

When analyzing system activity:
1. Use query_recent_events or summarize_activity to gather data
2. Identify patterns, anomalies, or security concerns
3. Explain your findings clearly

Always be concise. If a command fails, explain why and suggest alternatives.`

// QueryResult holds the agent's response to a single question.
type QueryResult struct {
	Content   string   // final LLM response text
	ToolCalls []string // pre-formatted: "tool_name(args)"
}

// Agent orchestrates the LLM reasoning loop with tool use and session persistence.
type Agent struct {
	provider llmbridge.Provider
	buf      *ringBuffer
	cm       *contextManager
	shell    *executor.ShellSession
	osName   string
	shName   string
}

// NewAgent wires up a provider, event buffer, and shell session.
func NewAgent(provider llmbridge.Provider, shell *executor.ShellSession, osName, shName string) *Agent {
	buf := newRingBuffer(ringCapacity)
	return &Agent{
		provider: provider,
		buf:      buf,
		cm:       newContextManager(buf),
		shell:    shell,
		osName:   osName,
		shName:   shName,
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
				System:    systemPrompt,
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
			System:      systemPrompt,
			Messages:    msgs,
			Tools:       systemTools,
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
			toolResult := dispatchTool(tc.Name, tc.Arguments, a.buf, a.shell)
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
