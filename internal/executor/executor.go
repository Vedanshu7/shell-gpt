// Package executor runs shell commands in a persistent session.
package executor

// Executor runs commands in a long-lived shell session.
// Commands share state: cwd, env vars, and shell functions persist across calls.
type Executor interface {
	// Run executes cmd and streams output to stdout/stderr.
	// Returns the command's exit error, or nil on success.
	Run(cmd string) error
	Close() error
}
