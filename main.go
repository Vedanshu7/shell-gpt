// shell-gpt — convert natural language tasks into OS-specific shell commands.
//
// Usage:
//
//	shell-gpt [flags] "your task description"
//
// Flags:
//
//	-dry-run  Print commands without executing them
//	-model    OpenAI model to use (default: gpt-4o-mini)
//
// The OPENAI_API_KEY environment variable must be set before running.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

const openAIURL = "https://api.openai.com/v1/chat/completions"

// Message is a single turn in an OpenAI chat conversation.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// openAIRequest is the JSON body sent to the chat completions endpoint.
type openAIRequest struct {
	Model    string    `json:"model"`
	Messages []Message `json:"messages"`
	Store    bool      `json:"store"`
}

// openAIResponse is the subset of the completions response we care about.
type openAIResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// client wraps an HTTP client and the API key for all OpenAI calls.
type client struct {
	apiKey     string
	httpClient *http.Client
}

// newClient creates a client using the OPENAI_API_KEY environment variable.
// It exits with a clear message if the variable is not set.
func newClient() *client {
	key := os.Getenv("OPENAI_API_KEY")
	if key == "" {
		log.Fatal("OPENAI_API_KEY is not set.\n" +
			"  macOS/Linux: export OPENAI_API_KEY=sk-...\n" +
			"  Windows:     set OPENAI_API_KEY=sk-...")
	}
	return &client{apiKey: key, httpClient: &http.Client{}}
}

// getCommands asks OpenAI to return raw shell commands for the given task
// on the current operating system.
func (c *client) getCommands(task, model string) ([]string, error) {
	prompt := fmt.Sprintf(
		"OS: %s\nTask: %s\n"+
			"Return ONLY raw commands, one per line, with no explanation, "+
			"numbering, markdown, or code fences.",
		runtime.GOOS, task,
	)

	payload := openAIRequest{
		Model:    model,
		Store:    true,
		Messages: []Message{{Role: "user", Content: prompt}},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, openAIURL, bytes.NewBuffer(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call OpenAI: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	var result openAIResponse
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	if result.Error != nil {
		return nil, fmt.Errorf("OpenAI API error: %s", result.Error.Message)
	}
	if len(result.Choices) == 0 {
		return nil, fmt.Errorf("OpenAI returned no choices")
	}

	return parseCommands(result.Choices[0].Message.Content), nil
}

// parseCommands splits a multi-line string into individual commands,
// stripping blank lines and comment/code-fence markers.
func parseCommands(raw string) []string {
	var cmds []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "```") {
			continue
		}
		cmds = append(cmds, line)
	}
	return cmds
}

// run executes a single shell command, streaming output to stdout/stderr.
// On Windows it uses PowerShell; on all other platforms it uses bash.
func run(cmd string) error {
	var command *exec.Cmd
	if runtime.GOOS == "windows" {
		command = exec.Command("powershell", "-Command", cmd)
	} else {
		command = exec.Command("bash", "-c", cmd)
	}
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	return command.Run()
}

func main() {
	dryRun := flag.Bool("dry-run", false, "Print commands without executing them")
	model := flag.String("model", "gpt-4o-mini", "OpenAI model to use")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: shell-gpt [flags] \"task description\"\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(1)
	}
	task := strings.Join(flag.Args(), " ")

	ai := newClient()

	cmds, err := ai.getCommands(task, *model)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	if len(cmds) == 0 {
		fmt.Println("No commands generated for that task.")
		return
	}

	fmt.Println("\nCommands:")
	for _, cmd := range cmds {
		fmt.Printf("  $ %s\n", cmd)
	}

	if *dryRun {
		fmt.Println("\n[dry-run] Skipping execution.")
		return
	}

	fmt.Print("\nExecute all? (y/n): ")
	var answer string
	fmt.Scanln(&answer)

	if strings.ToLower(strings.TrimSpace(answer)) != "y" {
		fmt.Println("Aborted.")
		return
	}

	for _, cmd := range cmds {
		fmt.Printf("\n$ %s\n", cmd)
		if err := run(cmd); err != nil {
			fmt.Fprintf(os.Stderr, "Error running command: %v\n", err)
		}
	}
}
