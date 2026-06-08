# sysai

Kernel-aware AI system agent. Observes OS activity at the lowest available level,
reasons about it with an LLM, and answers natural language questions about the
live machine or executes tasks on it.

```
$ sysai "what processes spawned in the last 60 seconds?"

In the last 60 seconds, 12 processes spawned:
  bash (pid 4231, uid 1000)
  curl (pid 4232, uid 1000) - fetched external URL
  python3 (pid 4235, uid 1000)
  ...
```

```
$ sysai "is anything connecting to external IPs?"

3 active external connections detected:
  python3 (pid 4235) -> 142.250.80.46:443  (Google)
  node    (pid 3981) -> 104.18.25.232:443  (Cloudflare)
  curl    (pid 4232) -> 93.184.216.34:443  (example.com)
```

```
$ sysai -provider anthropic -model claude-opus-4-8 "scan ports 1-1024 on localhost"

open tcp ports on localhost (1024 scanned):
  22   (1ms)
  80   (0ms)
  443  (1ms)
  5432 (0ms)
```

```
$ sysai -monitor

sysai: monitoring system activity (checking every 60s)

[ALERT 14:32:07] Unusual process: /tmp/.hidden spawned by bash (uid 1000).
  The process path is in /tmp and the name begins with a dot, which is
  atypical for legitimate software. Recommend investigating immediately.
```

## How It Works

1. A platform kernel observer captures system events with zero application
   instrumentation:
   - Linux: eBPF tracepoints (`sys_enter_execve`, `sys_enter_openat`,
     `sys_enter_connect`, `sched_process_exit`) via `cilium/ebpf`
   - macOS: `eslogger` (Endpoint Security, Ventura+) or ps/netstat polling
   - Windows: PowerShell `Get-Process` / `Get-NetTCPConnection` polling
2. Events are filtered in-kernel and stored in a 1-hour sliding ring buffer.
3. The AI agent (LLM with tool use) queries this buffer, runs shell commands,
   performs network recon, and reasons about system state to answer your question.

## Tech Stack

| Layer | Tech |
|-------|------|
| Kernel observer (Linux) | eBPF via `github.com/cilium/ebpf` |
| Kernel observer (macOS) | `eslogger` / Endpoint Security Framework |
| Kernel observer (Windows) | PowerShell polling |
| LLM routing | `github.com/Vedanshu7/llmbridge` |
| TUI | Charmbracelet (glamour, lipgloss, readline) |
| Language | Go 1.25 |

## Supported Providers

| Provider | Flag | Default model |
|----------|------|---------------|
| OpenAI | `-provider openai` | `gpt-4o-mini` |
| Anthropic | `-provider anthropic` | `claude-haiku-4-5` |
| Ollama (local) | `-provider ollama -base-url http://localhost:11434` | _(required)_ |
| LM Studio (local) | `-provider lmstudio -base-url http://localhost:1234` | _(required)_ |
| Groq | `-provider groq` | `llama-3.3-70b-versatile` |
| Together AI | `-provider together` | `meta-llama/Llama-3-70b-chat-hf` |
| OpenAI-compatible | `-provider openai-compat -base-url <url>` | _(required)_ |

A fallback provider can be set with `-fallback-provider` / `-fallback-model` so
that if the primary fails, requests are automatically retried against the fallback.

## Project Structure

```
sysai/
├── cmd/sysai/
│   └── main.go              # CLI entry point
├── internal/
│   ├── observer/
│   │   ├── observer.go      # Shared Event types + Observer interface
│   │   ├── linux.go         # eBPF observer  (build: linux)
│   │   ├── darwin.go        # ESF observer   (build: darwin)
│   │   └── windows.go       # ETW observer   (build: windows)
│   ├── ai/
│   │   ├── client.go        # llmbridge provider factory + logging middleware
│   │   ├── tools.go         # Tool definitions and dispatch (19 built-in tools)
│   │   ├── context.go       # Sliding-window event ring buffer
│   │   └── agent.go         # Reasoning loop
│   ├── executor/
│   │   ├── executor.go      # Executor interface
│   │   └── shell.go         # Persistent shell session + shell detection
│   ├── mcp/
│   │   ├── client.go        # MCP stdio client (JSON-RPC)
│   │   └── manager.go       # Reads ~/.config/shell-gpt/mcp.json, routes tool calls
│   ├── permissions/
│   │   └── permissions.go   # Interactive allow/deny prompts + ~/.config/shell-gpt/permissions.json
│   ├── ui/
│   │   ├── tui.go           # Interactive REPL (readline + glamour markdown)
│   │   ├── terminal.go      # Single-shot markdown renderer
│   │   └── settings.go      # Settings struct shared between CLI and TUI
│   └── env/
│       └── env.go           # .env file loader
├── ebpf/
│   └── monitor.c            # eBPF C source (compile via go generate on Linux)
├── go.mod
└── .env.example
```

## Setup

```bash
git clone https://github.com/Vedanshu7/shell-gpt
cd shell-gpt

# Set at least one provider key (add to .env or export directly)
export OPENAI_API_KEY=sk-...
# export ANTHROPIC_API_KEY=sk-ant-...
# export GROQ_API_KEY=gsk_...
# export TOGETHER_API_KEY=...

go build -o sysai ./cmd/sysai/
```

### Linux: compile eBPF programs

The eBPF tracepoints must be compiled before building on Linux.
Requires `clang` and Linux kernel headers.

```bash
go generate ./internal/observer/
go build -o sysai ./cmd/sysai/
sudo ./sysai "what is running?"
```

### macOS

No extra steps. `eslogger` (macOS Ventura+) is used automatically.
Grant Full Disk Access to Terminal in System Settings if prompted.

```bash
go build -o sysai ./cmd/sysai/
./sysai "what processes spawned in the last 5 minutes?"
```

### Windows

```powershell
go build -o sysai.exe ./cmd/sysai/
.\sysai.exe "is anything connecting to external IPs?"
```

## Usage

```
sysai [flags] "question or task"
sysai -monitor
sysai -i
```

| Flag | Default | Description |
|------|---------|-------------|
| `-provider <name>` | `openai` | LLM provider (see table above) |
| `-model <name>` | _(provider default)_ | Model name |
| `-base-url <url>` | — | Base URL for ollama, lmstudio, or openai-compat |
| `-fallback-provider <name>` | — | Fallback provider if primary fails |
| `-fallback-model <name>` | — | Model for the fallback provider |
| `-c` | — | Continue the last saved session |
| `-session <id>` | — | Continue a specific session by ID |
| `-monitor` | — | Continuous anomaly detection |
| `-interval <n>` | `60` | Monitor check interval in seconds |
| `-i` | — | Interactive TUI/REPL mode |
| `-mcp` | — | Load MCP servers from `~/.config/shell-gpt/mcp.json` |
| `-dry-run` | — | Print commands without executing them |
| `-continue-on-error` | — | Keep running after a command fails |
| `-temp <0.0–2.0>` | `1.0` | LLM temperature |
| `-max-tokens <n>` | `1000` | Max tokens per response |
| `-v` | — | Log LLM request latency and token usage to stderr |

### Quick examples

```bash
# Ask a question (OpenAI default)
sysai "what is running?"

# Use Anthropic Claude
sysai -provider anthropic -model claude-opus-4-8 "analyse network activity"

# Use a local Ollama model
sysai -provider ollama -model llama3.2 "show disk usage"

# Continuous monitoring with 30s interval
sysai -monitor -interval 30

# Interactive REPL
sysai -i

# With fallback: try Groq, fall back to OpenAI on error
sysai -provider groq -fallback-provider openai "explain what curl is doing"
```

## Session Persistence

Every query automatically saves a session. Use `-c` to resume exactly where you
left off, or `-session <id>` to jump to a specific past session.

```bash
sysai "what opened port 8080?"          # starts + saves a new session
sysai -c "who spawned that process?"    # continues the last session
sysai -session abc123 "follow-up"       # continues session abc123
```

Sessions are stored by `llmbridge` under `~/.local/share/llmbridge/sessions/`
(or `$XDG_DATA_HOME/llmbridge/sessions/` if set).

## Interactive TUI Mode (`-i`)

Starts a readline REPL with inline markdown rendering and a live spinner.
Slash commands are available inside the session:

| Command | Description |
|---------|-------------|
| `/model <name>` | Switch model mid-session |
| `/set temp <0.0–2.0>` | Adjust temperature |
| `/set max <n>` | Adjust max_tokens |
| `/settings` | Show current provider, model, temperature, max_tokens |
| `/provider` | Reminder of how to switch providers (requires restart) |
| `/help` | List all commands |
| `exit` / Ctrl+D | Quit |

Input history is saved to `~/.sysai_history` across sessions.

## Built-in Tools (19)

The agent has access to the following tools. Read-only tools run without
prompting; write/execute tools prompt for permission.

### Kernel telemetry
| Tool | Description |
|------|-------------|
| `query_recent_events` | Query the 1-hour kernel event ring buffer (process spawns, file opens, network connects) |
| `get_process_tree` | Return the full ancestry chain for a given PID |
| `summarize_activity` | Statistical summary of system activity: top processes, most-accessed paths, active connections |

### Shell & file
| Tool | Description |
|------|-------------|
| `run_command` | Execute any shell command and return stdout |
| `write_file` | Write or append text to a file |
| `read_file` | Read file contents (up to 32 KB, with optional offset) |
| `search_files` | Search by glob name pattern or regex content pattern |

### Network recon
| Tool | Description |
|------|-------------|
| `port_scan` | Concurrent TCP/UDP port scanner (individual ports, ranges, or combined) |
| `dns_lookup` | A, AAAA, MX, TXT, NS, CNAME, PTR lookups |
| `banner_grab` | Connect to a TCP port and read the service banner |
| `ssl_info` | TLS handshake details: cert subject, SANs, expiry, cipher, TLS version |
| `http_request` | Make HTTP requests (GET/POST/PUT/DELETE/PATCH/HEAD) with custom headers and body |

### Code execution & encoding
| Tool | Description |
|------|-------------|
| `run_code` | Execute an inline script (python3, ruby, node, perl, bash) |
| `encode_decode` | Base64, base64url, hex, URL, ROT13 encode/decode |
| `hash_data` | Compute MD5, SHA1, SHA256, SHA512 (or all at once) |

### Process & service management
| Tool | Description |
|------|-------------|
| `kill_process` | Send a signal to a process by PID or name |
| `manage_service` | Start/stop/restart/status a service (systemctl on Linux, brew services / launchctl on macOS) |
| `install_package` | Install a package via brew, apt, yum, dnf, pip, npm, or cargo |
| `get_system_info` | Structured snapshot of OS, CPU, memory, disk, network interfaces, and logged-in users |

## Permission System

Destructive and side-effecting tool calls (shell commands, file writes, service
management, etc.) prompt for confirmation before running. Read-only tools
(file reads, DNS, port scans, kernel telemetry) run silently.

```
sysai wants to run: run_command
   rm -rf /tmp/old-logs

[y] Allow once   [a] Always allow   [n] Deny  >
```

- **y** — allow this call once
- **a** — always allow this tool+command prefix (saved to `~/.config/shell-gpt/permissions.json`)
- **n** — deny

You can also edit `~/.config/shell-gpt/permissions.json` directly to add or
remove always-allow patterns.

## MCP Servers

Pass `-mcp` to load external tool servers defined in
`~/.config/shell-gpt/mcp.json`. Any tools advertised by those servers are
automatically added to the agent's tool set and routed to the correct server.

```json
{
  "servers": [
    {
      "name": "my-db-tools",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-postgres"],
      "env": { "POSTGRES_URL": "postgres://localhost/mydb" }
    }
  ]
}
```

## .env file

Create a `.env` file in the working directory (never commit it):

```
OPENAI_API_KEY=sk-proj-your-key-here
ANTHROPIC_API_KEY=sk-ant-your-key-here
GROQ_API_KEY=gsk_your-key-here
TOGETHER_API_KEY=your-key-here
```

## Security Note

- On Linux, `sysai` requires root or `CAP_BPF + CAP_PERFMON` for eBPF access.
- The agent prompts before executing destructive shell commands, writing files,
  or managing services. Review carefully before approving.
- `port_scan`, `banner_grab`, and `ssl_info` make outbound network connections
  to the target host — only run against hosts you own or have permission to test.
- `ssl_info` intentionally skips certificate verification to fingerprint all
  certs (including expired or self-signed ones).

## License

[MIT](LICENSE)
