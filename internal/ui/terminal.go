package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/glamour"
)

// RenderOnce renders markdown to stdout without a readline session (single-query mode).
func RenderOnce(markdown string) {
	r, err := glamour.NewTermRenderer(glamour.WithAutoStyle(), glamour.WithWordWrap(0))
	if err != nil {
		fmt.Println(markdown)
		return
	}
	out, err := r.Render(stripHR(markdown))
	if err != nil {
		fmt.Println(markdown)
		return
	}
	fmt.Print(out)
}

// stripHR replaces markdown horizontal rules (---, ***, ___) with a blank line so glamour
// does not render them as a row of dashes that visually frame the prompt area.
func stripHR(md string) string {
	lines := strings.Split(md, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "---" || t == "***" || t == "___" || t == "- - -" || t == "* * *" {
			out = append(out, "")
		} else {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}
