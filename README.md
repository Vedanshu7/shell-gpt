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
     (native ETW planned)
2. Events are filtered in-kernel and stored in a 1-hour sliding ring buffer.
3. The AI agent (LLM with tool use) queries this buffer, runs shell commands,
   and reasons about system state to answer your question.

## Tech Stack

| Layer | Tech |
|-------|------|
| Kernel observer (Linux) | eBPF via `github.com/cilium/ebpf` |
| Kernel observer (macOS) | `eslogger` / Endpoint Security Framework |
| Kernel observer (Windows) | PowerShell polling |
| AI | OpenAI (any model, default `gpt-4o-mini`) |
| Language | Go 1.22 |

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
│   │   ├── client.go        # OpenAI HTTP client
│   │   ├── tools.go         # LLM tool definitions
│   │   ├── context.go       # Sliding-window event buffer
│   │   └── agent.go         # Reasoning loop
│   ├── executor/
│   │   ├── executor.go      # Executor interface
│   │   └── shell.go         # Persistent shell session + shell detection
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

# Set your OpenAI API key (or add to .env)
export OPENAI_API_KEY=sk-...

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

| Command | Description |
|---------|-------------|
| `sysai "question"` | Answer a natural language question about the system |
| `sysai "install nginx"` | Generate and execute shell commands |
| `sysai -dry-run "task"` | Show commands without executing |
| `sysai -monitor` | Continuous anomaly detection (60s interval) |
| `sysai -monitor -interval 30` | Monitor with 30s check interval |
| `sysai -i` | Interactive REPL mode |
| `sysai -model gpt-4o "question"` | Use a specific model |
| `sysai -continue-on-error "task"` | Keep running after a command fails |

## .env file

Create a `.env` file in the working directory (never commit it):

```
OPENAI_API_KEY=sk-proj-your-key-here
```

## Security Note

- On Linux, `sysai` requires root or `CAP_BPF + CAP_PERFMON` for eBPF access.
- Always review generated commands before confirming.
- The AI observes system state but cannot act without your confirmation
  (unless you pass a command-style query and answer `y`).

## License

[MIT](LICENSE)
