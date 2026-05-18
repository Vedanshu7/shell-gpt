# shell-gpt

> Type what you want done. Get the exact shell commands to do it.

`shell-gpt` is a CLI tool that takes a plain-English task description, sends it to OpenAI GPT, and returns the OS-specific commands needed — then asks you to confirm before running them.

## Demo

```
$ shell-gpt "install numpy and pandas"

Commands:
$ pip install numpy
$ pip install pandas

Execute? (y/n): y
$ pip install numpy
Successfully installed numpy-2.2.2
$ pip install pandas
Successfully installed pandas-2.2.0
```

## Tech Stack

- **Language:** Go
- **AI:** OpenAI GPT-4o-mini
- **OS support:** Windows (PowerShell), macOS/Linux (bash)

## Setup

```bash
git clone https://github.com/Vedanshu7/shell-gpt
cd shell-gpt

# Set your OpenAI API key
export OPENAI_API_KEY=sk-proj-your-key-here      # macOS/Linux
set OPENAI_API_KEY=sk-proj-your-key-here          # Windows

go run main.go "your task here"
```

### Build a binary

```bash
go build -o shell-gpt main.go
./shell-gpt "update all pip packages"
```

## Usage Examples

| Task | Example |
|------|---------|
| Install a package | `shell-gpt "install ffmpeg"` |
| System update | `shell-gpt "update all packages"` |
| Disk info | `shell-gpt "show disk usage"` |
| File operations | `shell-gpt "create folder called logs in /tmp"` |
| Service management | `shell-gpt "restart nginx"` |

## Security Note

- Always review commands before confirming with `y`
- Run as admin/sudo only when required
- Never commit your `.env` or API key — see `.env.example`

## License

[MIT](LICENSE)
