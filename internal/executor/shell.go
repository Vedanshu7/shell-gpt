package executor

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// sentinelFmt is written after each command so we know when output is done.
// The format is: __SYSAI_DONE_<exitcode>__
const sentinelFmt = `echo __SYSAI_DONE_$?__`
const sentinelPS  = `Write-Output "__SYSAI_DONE_$LASTEXITCODE__"`
const sentinelPfx = "__SYSAI_DONE_"

// ShellSession holds a persistent shell process with piped stdin/stdout.
type ShellSession struct {
	bin    string
	name   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Scanner
}

// New detects the best available shell and opens a persistent session.
func New() (*ShellSession, error) {
	bin, name := detectShell()
	return openSession(bin, name)
}

func openSession(bin, name string) (*ShellSession, error) {
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "windows" && (name == "pwsh" || name == "powershell"):
		cmd = exec.Command(bin, "-NoProfile", "-NonInteractive", "-Command", "-")
	case runtime.GOOS == "windows":
		cmd = exec.Command(bin, "/Q")
	case name == "zsh":
		// zsh uses -f (fast startup) to skip all rc files.
		cmd = exec.Command(bin, "-f")
	case name == "bash":
		cmd = exec.Command(bin, "--norc", "--noprofile")
	default:
		cmd = exec.Command(bin)
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", bin, err)
	}

	return &ShellSession{
		bin:    bin,
		name:   name,
		cmd:    cmd,
		stdin:  stdin,
		stdout: bufio.NewScanner(stdout),
	}, nil
}

// Run executes a single command and blocks until it completes.
// Output is streamed to os.Stdout line by line.
// The exit code is returned as a non-nil error when non-zero.
func (s *ShellSession) Run(cmd string) error {
	sentinel := sentinelFmt
	if runtime.GOOS == "windows" && (s.name == "pwsh" || s.name == "powershell") {
		sentinel = sentinelPS
	}

	line := cmd + "\n" + sentinel + "\n"
	if _, err := io.WriteString(s.stdin, line); err != nil {
		return fmt.Errorf("write command: %w", err)
	}

	var exitCode int
	for s.stdout.Scan() {
		text := s.stdout.Text()
		if strings.HasPrefix(text, sentinelPfx) {
			code := strings.TrimSuffix(strings.TrimPrefix(text, sentinelPfx), "__")
			fmt.Sscanf(code, "%d", &exitCode)
			break
		}
		fmt.Println(text)
	}

	if exitCode != 0 {
		return fmt.Errorf("exited with code %d", exitCode)
	}
	return nil
}

// RunCapture executes a command and returns the combined output as a string.
func (s *ShellSession) RunCapture(cmd string) (string, error) {
	sentinel := sentinelFmt
	if runtime.GOOS == "windows" && (s.name == "pwsh" || s.name == "powershell") {
		sentinel = sentinelPS
	}

	line := cmd + "\n" + sentinel + "\n"
	if _, err := io.WriteString(s.stdin, line); err != nil {
		return "", fmt.Errorf("write command: %w", err)
	}

	var sb strings.Builder
	var exitCode int
	for s.stdout.Scan() {
		text := s.stdout.Text()
		if strings.HasPrefix(text, sentinelPfx) {
			code := strings.TrimSuffix(strings.TrimPrefix(text, sentinelPfx), "__")
			fmt.Sscanf(code, "%d", &exitCode)
			break
		}
		sb.WriteString(text)
		sb.WriteByte('\n')
	}

	if exitCode != 0 {
		return sb.String(), fmt.Errorf("exited with code %d", exitCode)
	}
	return sb.String(), nil
}

func (s *ShellSession) Close() error {
	_ = s.stdin.Close()
	return s.cmd.Wait()
}

// ShellName returns the detected shell's name (e.g. "zsh", "bash", "pwsh").
func (s *ShellSession) ShellName() string { return s.name }

// detectShell returns the binary path and name of the best available shell.
func detectShell() (bin, name string) {
	if runtime.GOOS == "windows" {
		return detectWindowsShell()
	}
	return detectUnixShell()
}

func detectUnixShell() (bin, name string) {
	// 1. Prefer $SHELL if set and the binary exists.
	if envShell := os.Getenv("SHELL"); envShell != "" {
		if _, err := exec.LookPath(envShell); err == nil {
			return envShell, baseName(envShell)
		}
	}
	// 2. Try common shells in preference order.
	for _, sh := range []string{"zsh", "bash", "sh"} {
		if path, err := exec.LookPath(sh); err == nil {
			return path, sh
		}
	}
	// 3. POSIX fallback — always present.
	return "/bin/sh", "sh"
}

func detectWindowsShell() (bin, name string) {
	for _, sh := range []string{"pwsh", "powershell"} {
		if path, err := exec.LookPath(sh); err == nil {
			return path, sh
		}
	}
	return "cmd", "cmd"
}

// OSName returns a human-readable OS name for the current platform.
func OSName() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	case "windows":
		return "Windows"
	default:
		return runtime.GOOS
	}
}

func baseName(path string) string {
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return path
	}
	return path[i+1:]
}
