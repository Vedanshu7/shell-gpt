# shell-gpt — Improvement Roadmap

## Near-term

- **`--dry-run` flag** — show commands without prompting to execute
- **Command history** — save past prompts/commands to `~/.shell-gpt-history`
- **Claude support** — add `--model claude` to use Anthropic as backend alongside OpenAI
- **Shell completion** — bash/zsh autocomplete for common task patterns

## Security

- **Sandboxed execution** — run commands inside a Docker container for untrusted tasks
- **Command allowlist/denylist** — block destructive patterns (`rm -rf`, `DROP TABLE`, etc.)
- **Prompt injection defense** — sanitize task input before sending to LLM

## UX

- **Interactive mode** — REPL-style shell where you chain tasks in one session
- **Undo support** — reverse the last executed command where possible
- **Color output** — highlight commands, warnings, and confirmations with color

## Distribution

- **Homebrew formula** — `brew install shell-gpt`
- **GitHub Actions CI** — build + release binaries for macOS/Linux/Windows on tag push
- **Docker image** — `docker run vedanshu7/shell-gpt "your task"`
