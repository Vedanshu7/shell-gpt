package ui

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/lipgloss"
	"github.com/chzyer/readline"
)

// QueryFunc is the callback the session calls for each user question.
type QueryFunc func(ctx context.Context, question string, s Settings) (content string, toolCalls []string, err error)

var (
	purple = lipgloss.Color("99")
	gray   = lipgloss.Color("240")
	green  = lipgloss.Color("78")
	red    = lipgloss.Color("196")

	dimStyle = lipgloss.NewStyle().Foreground(gray)
	greenStyle  = lipgloss.NewStyle().Foreground(green)
	redStyle    = lipgloss.NewStyle().Foreground(red)
	brandStyle  = lipgloss.NewStyle().Foreground(purple).Bold(true)
	spinStyle   = lipgloss.NewStyle().Foreground(purple)

	spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
)

// RunSession starts a Claude Code-style REPL: readline input, inline markdown output.
// Ctrl+C clears the line. Ctrl+D or "exit" quits.
func RunSession(ctx context.Context, sessionID string, prevTurns int, settings Settings, queryFn QueryFunc) error {
	rl, err := readline.NewEx(&readline.Config{
		Prompt:          "> ",
		HistoryFile:     os.ExpandEnv("$HOME/.sysai_history"),
		InterruptPrompt: "",
		EOFPrompt:       "",
	})
	if err != nil {
		return err
	}
	defer rl.Close()

	renderer, err := glamour.NewTermRenderer(glamour.WithAutoStyle(), glamour.WithWordWrap(0))
	if err != nil {
		return err
	}

	// Disable any mouse tracking left over from a previous session (e.g. bubbletea).
	fmt.Print("\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l")

	// Header — same minimal style as Claude Code.
	fmt.Println()
	fmt.Println(brandStyle.Render("  sysai") + "  " + dimStyle.Render(settings.Summary()))
	if prevTurns > 0 {
		fmt.Println(dimStyle.Render(fmt.Sprintf("  continuing · %d previous turns", prevTurns)))
	}
	fmt.Println(dimStyle.Render("  /help for commands · Ctrl+D or \"exit\" to quit"))
	fmt.Println()

	for {
		select {
		case <-ctx.Done():
			fmt.Println()
			return nil
		default:
		}

		line, err := rl.Readline()
		if err != nil {
			if err == readline.ErrInterrupt {
				// Ctrl+C: clear the current line, keep going.
				fmt.Println(dimStyle.Render("  (Ctrl+D or type exit to quit)"))
				continue
			}
			if err == io.EOF {
				fmt.Println()
				return nil
			}
			return err
		}

		q := strings.TrimSpace(line)
		if q == "" {
			continue
		}
		if q == "exit" || q == "quit" {
			fmt.Println()
			return nil
		}

		if strings.HasPrefix(q, "/") {
			settings = execCommand(q, settings)
			continue
		}

		// Spinner while waiting for the API.
		stop := startSpinner()
		content, toolCalls, qErr := queryFn(ctx, q, settings)
		stop()

		if qErr != nil {
			fmt.Println(redStyle.Render("  error: " + qErr.Error()))
			continue
		}

		for _, tc := range toolCalls {
			fmt.Println(greenStyle.Render("  → ") + dimStyle.Render(tc))
		}
		if content != "" {
			if out, rErr := renderer.Render(stripHR(content)); rErr == nil {
				fmt.Print(out)
			} else {
				fmt.Println(content)
			}
		}
	}
}

// execCommand handles /slash commands and returns updated settings.
func execCommand(raw string, s Settings) Settings {
	parts := strings.Fields(raw)
	switch parts[0] {

	case "/model":
		if len(parts) < 2 {
			fmt.Println(dimStyle.Render("  usage: /model <name>"))
		} else {
			s.Model = parts[1]
			fmt.Println(greenStyle.Render("  ✓ ") + dimStyle.Render("model → "+parts[1]))
		}

	case "/set":
		if len(parts) < 3 {
			fmt.Println(dimStyle.Render("  usage: /set temp|max <value>"))
		} else {
			switch parts[1] {
			case "temp", "temperature":
				v, err := strconv.ParseFloat(parts[2], 64)
				if err != nil || v < 0 || v > 2 {
					fmt.Println(redStyle.Render("  invalid temp — must be 0.0–2.0"))
				} else {
					s.Temperature = v
					fmt.Println(greenStyle.Render("  ✓ ") + dimStyle.Render(fmt.Sprintf("temperature → %.2f", v)))
				}
			case "max", "max_tokens":
				v, err := strconv.Atoi(parts[2])
				if err != nil || v < 1 {
					fmt.Println(redStyle.Render("  invalid max_tokens"))
				} else {
					s.MaxTokens = v
					fmt.Println(greenStyle.Render("  ✓ ") + dimStyle.Render(fmt.Sprintf("max_tokens → %d", v)))
				}
			default:
				fmt.Println(redStyle.Render("  unknown setting: " + parts[1]))
			}
		}

	case "/provider":
		fmt.Println(dimStyle.Render("  to switch providers, restart with:"))
		fmt.Println(dimStyle.Render("    sysai -provider <name> -model <model>"))

	case "/settings":
		fmt.Println(dimStyle.Render(fmt.Sprintf(
			"  provider:    %s\n  model:       %s\n  temperature: %.2f\n  max_tokens:  %d",
			s.Provider, s.Model, s.Temperature, s.MaxTokens,
		)))

	case "/help":
		fmt.Println(dimStyle.Render(
			"  /model <name>           switch model (e.g. claude-opus-4-7, gpt-4o)\n" +
				"  /set temp <0.0–2.0>     set temperature\n" +
				"  /set max <n>            set max_tokens\n" +
				"  /settings               show current settings\n" +
				"  /provider               how to switch provider\n" +
				"  exit  or  Ctrl+D        quit",
		))

	default:
		fmt.Println(redStyle.Render("  unknown command: " + parts[0] + "  (try /help)"))
	}
	fmt.Println()
	return s
}

// startSpinner shows an animated spinner. Call the returned func to stop it.
func startSpinner() func() {
	var stopped int32
	go func() {
		i := 0
		for atomic.LoadInt32(&stopped) == 0 {
			fmt.Printf("\r  %s %s", spinStyle.Render(spinnerFrames[i%len(spinnerFrames)]), dimStyle.Render("thinking…"))
			i++
			time.Sleep(80 * time.Millisecond)
		}
		fmt.Print("\r\033[K") // clear the spinner line
	}()
	return func() {
		atomic.StoreInt32(&stopped, 1)
		time.Sleep(100 * time.Millisecond)
	}
}
