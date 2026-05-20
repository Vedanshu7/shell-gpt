package ui

import "fmt"

// Settings holds per-session LLM parameters, changeable from the TUI.
type Settings struct {
	Provider    string
	Model       string
	Temperature float64
	MaxTokens   int
}

// Summary returns a compact one-line description for the header.
func (s Settings) Summary() string {
	return fmt.Sprintf("%s/%s  ·  temp:%.1f  ·  max:%d",
		s.Provider, s.Model, s.Temperature, s.MaxTokens)
}
