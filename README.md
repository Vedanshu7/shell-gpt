# shell-gpt

Type what you want done. Get the exact shell commands to do it.

`shell-gpt` is available as a CLI tool and as a web application. Both take a plain-English task description, send it to OpenAI GPT, and return OS-specific commands to run.

## Demo

```
$ shell-gpt "install numpy and pandas"

Commands:
  $ pip install numpy
  $ pip install pandas

Execute all? (y/n): y
$ pip install numpy
Successfully installed numpy-2.2.2
$ pip install pandas
Successfully installed pandas-2.2.0
```

## Tech Stack

| Layer | Tech |
|-------|------|
| CLI | Go |
| Web UI | React, Vite, Tailwind CSS |
| AI | OpenAI GPT-4o-mini |
| OS support | Windows (PowerShell), macOS/Linux (bash) |

## Project Structure

```
shell-gpt/
├── main.go         # CLI entry point
├── go.mod
├── web/            # React web application
│   ├── src/
│   │   ├── App.jsx
│   │   └── components/
│   │       └── ChatInterface.jsx
│   ├── package.json
│   └── tailwind.config.js
├── .env.example
└── LICENSE
```

## CLI Setup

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

### CLI flags

| Flag | Default | Description |
|------|---------|-------------|
| `-dry-run` | false | Print commands without executing them |
| `-model` | `gpt-4o-mini` | OpenAI model to use |

## Web UI Setup

```bash
cd web
npm install
npm run dev
```

## Usage Examples

| Task | Command |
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
