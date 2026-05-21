// sysai: kernel-aware AI system agent.
//
// Observes OS activity at the kernel level (eBPF on Linux, ESF on macOS, ETW
// on Windows), reasons about it using an LLM, and takes actions or answers
// natural language queries about the live machine.
//
// Usage:
//
//	sysai [flags] "natural language query"
//	sysai -monitor
//	sysai -i
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Vedanshu7/llmbridge"
	"github.com/Vedanshu7/shell-gpt/internal/ai"
	"github.com/Vedanshu7/shell-gpt/internal/env"
	"github.com/Vedanshu7/shell-gpt/internal/executor"
	"github.com/Vedanshu7/shell-gpt/internal/mcp"
	"github.com/Vedanshu7/shell-gpt/internal/observer"
	"github.com/Vedanshu7/shell-gpt/internal/permissions"
	"github.com/Vedanshu7/shell-gpt/internal/ui"
)

func main() {
	// Provider flags
	provider := flag.String("provider", "openai", "LLM provider: openai, anthropic, ollama, lmstudio, groq, together, openai-compat")
	model    := flag.String("model", "", "Model name (default depends on provider)")
	baseURL  := flag.String("base-url", "", "Base URL for ollama, lmstudio, or openai-compat providers")

	// Session flags
	cont      := flag.Bool("c", false, "Continue the last session")
	sessionID := flag.String("session", "", "Continue a specific session by ID")

	// Behaviour flags
	dryRun    := flag.Bool("dry-run", false, "Print commands without executing them")
	contOnErr := flag.Bool("continue-on-error", false, "Keep running after a command fails")
	monitor   := flag.Bool("monitor", false, "Continuous background anomaly monitoring")
	interval  := flag.Int("interval", 60, "Monitor check interval in seconds")
	interactive := flag.Bool("i", false, "Interactive TUI mode")
	enableMCP := flag.Bool("mcp", false, "Load MCP servers from ~/.config/shell-gpt/mcp.json")
	verbose   := flag.Bool("v", false, "Log LLM request latency and token usage to stderr")

	// Fallback provider flags
	fallbackProvider := flag.String("fallback-provider", "", "Fallback LLM provider if primary fails (e.g. anthropic)")
	fallbackModel    := flag.String("fallback-model", "", "Model for the fallback provider")

	// LLM parameter flags (can also be changed inside TUI)
	temperature := flag.Float64("temp", 1.0, "LLM temperature (0.0–2.0)")
	maxTokens   := flag.Int("max-tokens", 1000, "Max tokens per response")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage:
  sysai [flags] "question or task"
  sysai -monitor
  sysai -i

Provider examples:
  sysai -provider openai    -model gpt-4o             "what's running?"
  sysai -provider anthropic -model claude-opus-4-7    "analyse network"
  sysai -provider ollama    -model llama3.2            "show disk usage"
  sysai -provider lmstudio  -model phi-4              "list processes"

Session examples:
  sysai "first question"           # starts a new session, saves it
  sysai -c "follow-up question"    # continues the last session
  sysai -session <id> "question"   # continues a specific session

TUI commands (inside -i mode):
  /model <name>        switch model
  /set temp <0-2>      set temperature
  /set max <n>         set max_tokens
  /settings            show current settings
  /help                show all commands

Flags:
`)
		flag.PrintDefaults()
	}
	flag.Parse()

	// Load .env before reading any env vars.
	if err := env.Load(".env"); err != nil {
		log.Fatalf("load .env: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Resolve the LLM provider (with optional fallback router).
	var llmProvider llmbridge.Provider
	var provErr error
	if *fallbackProvider != "" {
		llmProvider, provErr = ai.NewProviderWithFallback(*provider, *model, *fallbackProvider, *fallbackModel, *baseURL)
	} else {
		llmProvider, provErr = ai.NewProvider(*provider, *model, *baseURL)
	}
	if provErr != nil {
		log.Fatalf("provider: %v", provErr)
	}
	if *verbose {
		llmProvider = ai.WithLogging(llmProvider)
	}

	// Resolve session (continue existing or start new).
	session, err := resolveSession(*cont, *sessionID, llmProvider)
	if err != nil {
		log.Fatalf("session: %v", err)
	}

	// Start the platform-specific kernel observer.
	obs, err := observer.New()
	if err != nil {
		log.Fatalf("observer: %v", err)
	}
	defer obs.Close()

	events, err := obs.Subscribe(ctx)
	if err != nil {
		log.Fatalf("subscribe: %v", err)
	}

	// Open a persistent shell session.
	shell, err := executor.New()
	if err != nil {
		log.Fatalf("shell session: %v", err)
	}
	defer shell.Close()

	// Load permission store (~/.config/shell-gpt/permissions.json).
	perms, err := permissions.Load()
	if err != nil {
		log.Printf("warning: could not load permissions: %v", err)
		perms, _ = permissions.Load()
	}

	// Load MCP servers if enabled.
	var mcpManager *mcp.Manager
	if *enableMCP {
		mcpManager, err = mcp.LoadManager()
		if err != nil {
			log.Printf("warning: mcp: %v", err)
		}
		if mcpManager != nil {
			defer mcpManager.Close()
		}
	}

	agent := ai.NewAgent(llmProvider, shell, perms, mcpManager, executor.OSName(), shell.ShellName())
	go agent.Ingest(ctx, events)

	_ = dryRun
	_ = contOnErr

	settings := ui.Settings{
		Provider:    *provider,
		Model:       *model,
		Temperature: *temperature,
		MaxTokens:   *maxTokens,
	}
	if settings.Model == "" {
		settings.Model = defaultModel(*provider)
	}

	switch {
	case *monitor:
		agent.Monitor(ctx, *interval)

	case *interactive:
		prevTurns := 0
		if session != nil {
			prevTurns = len(session.Messages)
		}
		queryFn := func(qCtx context.Context, question string, s ui.Settings) (string, []string, error) {
			result, err := agent.QueryRaw(qCtx, question, session, s.Temperature, s.MaxTokens, s.Model)
			if err != nil {
				return "", nil, err
			}
			return result.Content, result.ToolCalls, nil
		}
		if err := ui.RunSession(ctx, session.ID, prevTurns, settings, queryFn); err != nil {
			fmt.Fprintf(os.Stderr, "tui: %v\n", err)
		}

	case flag.NArg() > 0:
		question := strings.Join(flag.Args(), " ")
		result, err := agent.QueryRaw(ctx, question, session, *temperature, *maxTokens, *model)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		for _, tc := range result.ToolCalls {
			fmt.Println("  → " + tc)
		}
		ui.RenderOnce(result.Content)

	default:
		flag.Usage()
		os.Exit(1)
	}
}

func resolveSession(cont bool, id string, p llmbridge.Provider) (*llmbridge.Session, error) {
	switch {
	case id != "":
		s, err := llmbridge.LoadSession(id)
		if err != nil {
			return nil, fmt.Errorf("load session %s: %w", id, err)
		}
		fmt.Fprintf(os.Stderr, "sysai: continuing session %s (%d turns)\n", s.ID, len(s.Messages))
		return s, nil

	case cont:
		s, err := llmbridge.LoadLatestSession()
		if err != nil {
			return nil, fmt.Errorf("load latest session: %w", err)
		}
		if s == nil {
			fmt.Fprintln(os.Stderr, "sysai: no previous session found, starting new one")
			return llmbridge.NewSession(p.Name(), ""), nil
		}
		fmt.Fprintf(os.Stderr, "sysai: continuing session %s (%d turns)\n", s.ID, len(s.Messages))
		return s, nil

	default:
		return llmbridge.NewSession(p.Name(), ""), nil
	}
}

// defaultModel returns a sensible default model name for providers that require one.
func defaultModel(provider string) string {
	switch provider {
	case "anthropic":
		return "claude-haiku-4-5"
	case "openai":
		return "gpt-4o-mini"
	case "groq":
		return "llama-3.3-70b-versatile"
	case "together":
		return "meta-llama/Llama-3-70b-chat-hf"
	default:
		return ""
	}
}
