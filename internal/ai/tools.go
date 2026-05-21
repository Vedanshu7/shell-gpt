package ai

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Vedanshu7/llmbridge"
	"github.com/Vedanshu7/llmbridge/toolbuilder"
	"github.com/Vedanshu7/shell-gpt/internal/observer"
)

// mcpDispatcher is the interface the agent uses to route tool calls to MCP servers.
type mcpDispatcher interface {
	Dispatch(name, argsJSON string) (string, bool)
	Tools() []llmbridge.Tool
}

// builtinTools is the fixed set of local tools (defined via toolbuilder).
var builtinTools = []llmbridge.Tool{
	// Kernel telemetry
	toolbuilder.New("query_recent_events").
		Desc("Query recent kernel-level system events (process spawns, file opens, network connections). Returns a JSON array of matching events.").
		Param("event_type", "string", "Filter by event type. Omit to return all types.").
		Enum("event_type", "process_spawn", "process_exit", "file_open", "network_connect").
		Param("since_minutes", "integer", "Return events from the last N minutes. Default 10.").
		Param("filter_path", "string", "Only return events where the process path or file path contains this string.").
		Param("filter_process", "string", "Only return events where the process name contains this string.").
		Build(),

	toolbuilder.New("run_command").
		Desc("Execute any shell command on the system and return its stdout output. Use for reading system state, writing files, managing processes, configuring networking, installing software, or any other task that can be expressed as a shell command.").
		Param("command", "string", "The shell command to execute.").
		Required("command").
		Build(),

	toolbuilder.New("write_file").
		Desc("Write text content to a file. Creates the file if it does not exist, overwrites it by default. Use for creating config files, scripts, cron jobs, etc.").
		Param("path", "string", "Absolute or relative path of the file to write.").
		Param("content", "string", "Text content to write.").
		Param("append", "boolean", "If true, append to the file instead of overwriting it.").
		Required("path", "content").
		Build(),

	toolbuilder.New("read_file").
		Desc("Read the contents of a file. Optionally specify a byte offset and length. Output is capped at 32 KB.").
		Param("path", "string", "Path to the file to read.").
		Param("offset", "integer", "Byte offset to start reading from (optional).").
		Param("length", "integer", "Number of bytes to read (optional, max 32768).").
		Required("path").
		Build(),

	toolbuilder.New("search_files").
		Desc("Search for files by name pattern (glob) or content pattern (regex). Returns matching file paths and optionally matching lines.").
		Param("root", "string", "Directory to search in.").
		Param("name_pattern", "string", "Glob pattern for file names, e.g. '*.log', '*.conf' (optional).").
		Param("content_pattern", "string", "Regex pattern to search inside file contents (optional).").
		Param("max_results", "integer", "Maximum number of results to return (default 50).").
		Required("root").
		Build(),

	toolbuilder.New("http_request").
		Desc("Make an HTTP request and return the response status code and body. Use for calling REST APIs, checking service endpoints, downloading data, or testing connectivity.").
		Param("method", "string", "HTTP method.").
		Enum("method", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD").
		Param("url", "string", "The full URL to request.").
		Param("body", "string", "Request body for POST/PUT/PATCH requests.").
		Param("headers", "string", "Extra request headers, one per line in 'Name: Value' format.").
		Required("method", "url").
		Build(),

	// Network recon
	toolbuilder.New("port_scan").
		Desc("Scan open ports on a host. Supports individual ports (22,80,443), ranges (1-1024), or both combined. Returns open ports with response latency.").
		Param("host", "string", "Hostname or IP address to scan.").
		Param("ports", "string", "Port specification: individual '22,80,443', range '1-1024', or combined '22,80,100-200'.").
		Param("timeout_ms", "integer", "Connect timeout per port in milliseconds (default 500).").
		Param("protocol", "string", "Protocol to use: tcp or udp (default tcp).").
		Required("host", "ports").
		Build(),

	toolbuilder.New("dns_lookup").
		Desc("Perform DNS lookups for a host. Supports A, AAAA, MX, TXT, NS, CNAME, and PTR records.").
		Param("host", "string", "Hostname or IP (for PTR lookups).").
		Param("record_type", "string", "DNS record type to query (default A).").
		Enum("record_type", "A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR").
		Required("host").
		Build(),

	toolbuilder.New("banner_grab").
		Desc("Connect to a TCP port and read the service banner. Optionally send a probe string first. Useful for fingerprinting SSH, FTP, SMTP, HTTP, Telnet services.").
		Param("host", "string", "Target hostname or IP.").
		Param("port", "integer", "TCP port to connect to.").
		Param("probe", "string", "String to send after connecting (optional). Use '\\r\\n' for HTTP HEAD.").
		Param("timeout_ms", "integer", "Connection timeout in milliseconds (default 3000).").
		Required("host", "port").
		Build(),

	toolbuilder.New("ssl_info").
		Desc("Perform a TLS handshake and return certificate details: subject, issuer, SANs, expiry date, cipher suite, and TLS version.").
		Param("host", "string", "Target hostname.").
		Param("port", "integer", "TCP port (default 443).").
		Required("host").
		Build(),

	// Code execution
	toolbuilder.New("run_code").
		Desc("Execute an inline script in a specified language. The full script body is written to a temporary file and executed. Useful for running Python exploits, Ruby scripts, Node.js code, etc.").
		Param("language", "string", "Interpreter to use.").
		Enum("language", "python3", "python", "ruby", "node", "perl", "bash").
		Param("code", "string", "The full script to execute.").
		Required("language", "code").
		Build(),

	// Encoding / crypto
	toolbuilder.New("encode_decode").
		Desc("Encode or decode data using common formats. Useful for CTF challenges, payload crafting, and data analysis.").
		Param("operation", "string", "Whether to encode or decode.").
		Enum("operation", "encode", "decode").
		Param("format", "string", "Encoding format.").
		Enum("format", "base64", "base64url", "hex", "url", "rot13").
		Param("input", "string", "The string to encode or decode.").
		Required("operation", "format", "input").
		Build(),

	toolbuilder.New("hash_data").
		Desc("Compute cryptographic hashes of a string. Use 'all' to compute MD5, SHA1, SHA256, and SHA512 at once — useful for hash identification in CTF/pentest scenarios.").
		Param("input", "string", "String to hash.").
		Param("algorithm", "string", "Hash algorithm (default sha256).").
		Enum("algorithm", "md5", "sha1", "sha256", "sha512", "all").
		Required("input").
		Build(),

	// Process control
	toolbuilder.New("kill_process").
		Desc("Send a signal to a process by PID or by name (kills the first matching process). Default signal is SIGTERM.").
		Param("pid", "integer", "Process ID to signal (optional if name is given).").
		Param("name", "string", "Process name to kill — kills the first match (optional if pid is given).").
		Param("signal", "string", "Signal to send (default SIGTERM).").
		Enum("signal", "SIGTERM", "SIGKILL", "SIGHUP", "SIGSTOP", "SIGCONT").
		Build(),

	// Service management
	toolbuilder.New("manage_service").
		Desc("Start, stop, restart, or check the status of a system service. Uses systemctl on Linux, brew services / launchctl on macOS.").
		Param("action", "string", "Action to perform.").
		Enum("action", "start", "stop", "restart", "status", "enable", "disable").
		Param("service", "string", "Service name (e.g. 'nginx', 'postgresql', 'redis').").
		Required("action", "service").
		Build(),

	toolbuilder.New("install_package").
		Desc("Install a software package using the system package manager. Auto-detects brew (macOS) or apt (Linux) when manager is omitted.").
		Param("package", "string", "Package name to install.").
		Param("manager", "string", "Package manager to use. Omit to auto-detect.").
		Enum("manager", "brew", "apt", "yum", "dnf", "pip", "pip3", "npm", "cargo").
		Required("package").
		Build(),

	// System snapshot
	toolbuilder.New("get_system_info").
		Desc("Return a structured snapshot of system information: OS version, CPU, RAM, disk mounts, network interfaces, uptime, and logged-in users.").
		Param("category", "string", "Which category to return (default all).").
		Enum("category", "all", "os", "cpu", "memory", "disk", "network", "users").
		Build(),

	// Kernel telemetry (continued)
	toolbuilder.New("get_process_tree").
		Desc("Return the process ancestry chain for a given PID from observed kernel events.").
		Param("pid", "integer", "The process ID to look up.").
		Required("pid").
		Build(),

	toolbuilder.New("summarize_activity").
		Desc("Return a statistical summary of system activity in a time window: top processes, most-accessed paths, active connections.").
		Param("since_minutes", "integer", "Summarize activity from the last N minutes. Default 10.").
		Build(),
}

// toolArgs parses JSON argument string from a tool call.
func toolArgs(raw string) map[string]interface{} {
	var m map[string]interface{}
	_ = json.Unmarshal([]byte(raw), &m)
	return m
}

// dispatchTool executes a tool call and returns its result as a string.
func dispatchTool(name, argsJSON string, buf *ringBuffer, shell interface{ RunCapture(string) (string, error) }, mcp mcpDispatcher) string {
	args := toolArgs(argsJSON)
	get := func(key string, def interface{}) interface{} {
		if v, ok := args[key]; ok {
			return v
		}
		return def
	}

	switch name {
	// ── Kernel telemetry ──────────────────────────────────────────────────────
	case "query_recent_events":
		minutes := int(toFloat(get("since_minutes", 10.0)))
		since := time.Now().Add(-time.Duration(minutes) * time.Minute)
		evType := toString(get("event_type", ""))
		filterPath := toString(get("filter_path", ""))
		filterProc := toString(get("filter_process", ""))
		events := buf.Query(since, evType, filterPath, filterProc)
		b, _ := json.MarshalIndent(events, "", "  ")
		return string(b)

	case "get_process_tree":
		pid := uint32(toFloat(get("pid", 0.0)))
		chain := buf.ProcessAncestry(pid)
		b, _ := json.MarshalIndent(chain, "", "  ")
		return string(b)

	case "summarize_activity":
		minutes := int(toFloat(get("since_minutes", 10.0)))
		since := time.Now().Add(-time.Duration(minutes) * time.Minute)
		summary := buf.Summarize(since)
		b, _ := json.MarshalIndent(summary, "", "  ")
		return string(b)

	// ── Shell execution ───────────────────────────────────────────────────────
	case "run_command":
		cmd := toString(get("command", ""))
		if cmd == "" {
			return "error: command is required"
		}
		if shell == nil {
			return "error: no shell session available"
		}
		out, err := shell.RunCapture(cmd)
		if err != nil {
			return fmt.Sprintf("%s\nerror: %v", out, err)
		}
		if len(out) > 4000 {
			out = out[:4000] + "\n... (truncated)"
		}
		return out

	// ── File I/O ──────────────────────────────────────────────────────────────
	case "write_file":
		path := toString(get("path", ""))
		content := toString(get("content", ""))
		if path == "" {
			return "error: path is required"
		}
		flag := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		if ab, ok := args["append"].(bool); ok && ab {
			flag = os.O_WRONLY | os.O_CREATE | os.O_APPEND
		}
		f, err := os.OpenFile(path, flag, 0644)
		if err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		defer f.Close()
		if _, err := f.WriteString(content); err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		return fmt.Sprintf("wrote %d bytes to %s", len(content), path)

	case "read_file":
		path := toString(get("path", ""))
		if path == "" {
			return "error: path is required"
		}
		f, err := os.Open(path)
		if err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		defer f.Close()
		offset := int64(toFloat(get("offset", 0.0)))
		length := int(toFloat(get("length", 0.0)))
		if offset > 0 {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return fmt.Sprintf("error seeking: %v", err)
			}
		}
		const maxRead = 32768
		if length <= 0 || length > maxRead {
			length = maxRead
		}
		buf2 := make([]byte, length)
		n, err := f.Read(buf2)
		if err != nil && err != io.EOF {
			return fmt.Sprintf("error reading: %v", err)
		}
		return string(buf2[:n])

	case "search_files":
		root := toString(get("root", ""))
		if root == "" {
			return "error: root is required"
		}
		namePattern := toString(get("name_pattern", ""))
		contentPattern := toString(get("content_pattern", ""))
		maxResults := int(toFloat(get("max_results", 50.0)))
		if maxResults <= 0 {
			maxResults = 50
		}

		var contentRe *regexp.Regexp
		if contentPattern != "" {
			var err error
			contentRe, err = regexp.Compile(contentPattern)
			if err != nil {
				return fmt.Sprintf("error: invalid content_pattern: %v", err)
			}
		}

		var results []string
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || len(results) >= maxResults {
				return nil
			}
			if namePattern != "" {
				matched, _ := filepath.Match(namePattern, filepath.Base(path))
				if !matched {
					return nil
				}
			}
			if contentRe != nil {
				data, err := os.ReadFile(path)
				if err != nil {
					return nil
				}
				lines := strings.Split(string(data), "\n")
				for i, line := range lines {
					if contentRe.MatchString(line) {
						results = append(results, fmt.Sprintf("%s:%d: %s", path, i+1, strings.TrimSpace(line)))
						if len(results) >= maxResults {
							return nil
						}
					}
				}
			} else {
				results = append(results, path)
			}
			return nil
		})
		if len(results) == 0 {
			return "no matches found"
		}
		return strings.Join(results, "\n")

	// ── HTTP ──────────────────────────────────────────────────────────────────
	case "http_request":
		method := toString(get("method", "GET"))
		rawURL := toString(get("url", ""))
		body := toString(get("body", ""))
		headers := toString(get("headers", ""))
		if rawURL == "" {
			return "error: url is required"
		}
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, rawURL, bodyReader)
		if err != nil {
			return fmt.Sprintf("error building request: %v", err)
		}
		for _, line := range strings.Split(headers, "\n") {
			if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
				req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
		}
		client := &http.Client{Timeout: 30 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		out := fmt.Sprintf("HTTP %d %s\n%s", resp.StatusCode, resp.Status, string(respBody))
		if len(out) > 4000 {
			out = out[:4000] + "\n... (truncated)"
		}
		return out

	// ── Network recon ─────────────────────────────────────────────────────────
	case "port_scan":
		host := toString(get("host", ""))
		portsStr := toString(get("ports", ""))
		timeoutMs := int(toFloat(get("timeout_ms", 500.0)))
		proto := toString(get("protocol", "tcp"))
		if host == "" || portsStr == "" {
			return "error: host and ports are required"
		}
		ports, err := parsePorts(portsStr)
		if err != nil {
			return fmt.Sprintf("error parsing ports: %v", err)
		}
		timeout := time.Duration(timeoutMs) * time.Millisecond

		var mu sync.Mutex
		var open []portResult
		var wg sync.WaitGroup
		sem := make(chan struct{}, 200) // max 200 concurrent dials

		for _, p := range ports {
			wg.Add(1)
			sem <- struct{}{}
			go func(port int) {
				defer wg.Done()
				defer func() { <-sem }()
				addr := fmt.Sprintf("%s:%d", host, port)
				start := time.Now()
				conn, err := net.DialTimeout(proto, addr, timeout)
				if err == nil {
					conn.Close()
					mu.Lock()
					open = append(open, portResult{port, time.Since(start)})
					mu.Unlock()
				}
			}(p)
		}
		wg.Wait()

		if len(open) == 0 {
			return fmt.Sprintf("no open %s ports found on %s (scanned %d ports)", proto, host, len(ports))
		}
		sortResults(open, func(a, b portResult) bool { return a.port < b.port })
		var sb strings.Builder
		fmt.Fprintf(&sb, "open %s ports on %s (%d scanned):\n", proto, host, len(ports))
		for _, r := range open {
			fmt.Fprintf(&sb, "  %d  (%dms)\n", r.port, r.latency.Milliseconds())
		}
		return sb.String()

	case "dns_lookup":
		host := toString(get("host", ""))
		recType := strings.ToUpper(toString(get("record_type", "A")))
		if host == "" {
			return "error: host is required"
		}
		var lines []string
		switch recType {
		case "A", "AAAA":
			addrs, err := net.LookupHost(host)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			lines = addrs
		case "MX":
			mxs, err := net.LookupMX(host)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			for _, mx := range mxs {
				lines = append(lines, fmt.Sprintf("%s (pref %d)", mx.Host, mx.Pref))
			}
		case "TXT":
			txts, err := net.LookupTXT(host)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			lines = txts
		case "NS":
			nss, err := net.LookupNS(host)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			for _, ns := range nss {
				lines = append(lines, ns.Host)
			}
		case "CNAME":
			cname, err := net.LookupCNAME(host)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			lines = []string{cname}
		case "PTR":
			names, err := net.LookupAddr(host)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			lines = names
		default:
			return fmt.Sprintf("error: unsupported record type %q", recType)
		}
		if len(lines) == 0 {
			return "no records found"
		}
		return strings.Join(lines, "\n")

	case "banner_grab":
		host := toString(get("host", ""))
		port := int(toFloat(get("port", 0.0)))
		probe := toString(get("probe", ""))
		timeoutMs := int(toFloat(get("timeout_ms", 3000.0)))
		if host == "" || port == 0 {
			return "error: host and port are required"
		}
		timeout := time.Duration(timeoutMs) * time.Millisecond
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), timeout)
		if err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if probe != "" {
			probe = strings.ReplaceAll(probe, `\r\n`, "\r\n")
			probe = strings.ReplaceAll(probe, `\n`, "\n")
			_, _ = fmt.Fprint(conn, probe)
		}
		buf3 := make([]byte, 4096)
		n, _ := conn.Read(buf3)
		if n == 0 {
			return "no banner received"
		}
		return fmt.Sprintf("banner from %s:%d\n%s", host, port, strings.TrimSpace(string(buf3[:n])))

	case "ssl_info":
		host := toString(get("host", ""))
		port := int(toFloat(get("port", 443.0)))
		if port == 0 {
			port = 443
		}
		if host == "" {
			return "error: host is required"
		}
		conn, err := tls.Dial("tcp", fmt.Sprintf("%s:%d", host, port), &tls.Config{
			InsecureSkipVerify: true, // intentional for recon — we want to see bad certs too
			ServerName:         host,
		})
		if err != nil {
			return fmt.Sprintf("error: %v", err)
		}
		defer conn.Close()
		state := conn.ConnectionState()
		if len(state.PeerCertificates) == 0 {
			return "no certificate presented"
		}
		cert := state.PeerCertificates[0]
		var sb strings.Builder
		fmt.Fprintf(&sb, "subject:     %s\n", cert.Subject)
		fmt.Fprintf(&sb, "issuer:      %s\n", cert.Issuer)
		fmt.Fprintf(&sb, "not before:  %s\n", cert.NotBefore.Format(time.RFC3339))
		fmt.Fprintf(&sb, "not after:   %s\n", cert.NotAfter.Format(time.RFC3339))
		fmt.Fprintf(&sb, "tls version: %s\n", tlsVersionName(state.Version))
		fmt.Fprintf(&sb, "cipher:      %s\n", tls.CipherSuiteName(state.CipherSuite))
		if len(cert.DNSNames) > 0 {
			fmt.Fprintf(&sb, "san (dns):   %s\n", strings.Join(cert.DNSNames, ", "))
		}
		if len(cert.IPAddresses) > 0 {
			var ips []string
			for _, ip := range cert.IPAddresses {
				ips = append(ips, ip.String())
			}
			fmt.Fprintf(&sb, "san (ip):    %s\n", strings.Join(ips, ", "))
		}
		return sb.String()

	// ── Code execution ────────────────────────────────────────────────────────
	case "run_code":
		lang := toString(get("language", ""))
		code := toString(get("code", ""))
		if lang == "" || code == "" {
			return "error: language and code are required"
		}
		interp := map[string]string{
			"python3": "python3", "python": "python3",
			"ruby": "ruby", "node": "node", "perl": "perl", "bash": "bash",
		}[lang]
		if interp == "" {
			return fmt.Sprintf("error: unsupported language %q", lang)
		}
		ext := map[string]string{
			"python3": ".py", "python": ".py", "ruby": ".rb",
			"node": ".js", "perl": ".pl", "bash": ".sh",
		}[lang]
		tmp, err := os.CreateTemp("", "sysai-*"+ext)
		if err != nil {
			return fmt.Sprintf("error creating temp file: %v", err)
		}
		defer os.Remove(tmp.Name())
		if _, err := tmp.WriteString(code); err != nil {
			tmp.Close()
			return fmt.Sprintf("error writing script: %v", err)
		}
		tmp.Close()
		cmd := exec.Command(interp, tmp.Name())
		out, err := cmd.CombinedOutput()
		result := string(out)
		if len(result) > 4000 {
			result = result[:4000] + "\n... (truncated)"
		}
		if err != nil {
			return fmt.Sprintf("%s\nerror: %v", result, err)
		}
		return result

	// ── Encoding / crypto ─────────────────────────────────────────────────────
	case "encode_decode":
		op := toString(get("operation", ""))
		format := toString(get("format", ""))
		input := toString(get("input", ""))
		if op == "" || format == "" || input == "" {
			return "error: operation, format, and input are required"
		}
		switch {
		case format == "base64" && op == "encode":
			return base64.StdEncoding.EncodeToString([]byte(input))
		case format == "base64" && op == "decode":
			b, err := base64.StdEncoding.DecodeString(input)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			return string(b)
		case format == "base64url" && op == "encode":
			return base64.URLEncoding.EncodeToString([]byte(input))
		case format == "base64url" && op == "decode":
			b, err := base64.URLEncoding.DecodeString(input)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			return string(b)
		case format == "hex" && op == "encode":
			return hex.EncodeToString([]byte(input))
		case format == "hex" && op == "decode":
			b, err := hex.DecodeString(input)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			return string(b)
		case format == "url" && op == "encode":
			return url.QueryEscape(input)
		case format == "url" && op == "decode":
			s, err := url.QueryUnescape(input)
			if err != nil {
				return fmt.Sprintf("error: %v", err)
			}
			return s
		case format == "rot13":
			return strings.Map(rot13, input)
		default:
			return fmt.Sprintf("error: unsupported %s/%s", op, format)
		}

	case "hash_data":
		input := toString(get("input", ""))
		algo := toString(get("algorithm", "sha256"))
		if input == "" {
			return "error: input is required"
		}
		data := []byte(input)
		compute := func(name string, h []byte) string {
			return fmt.Sprintf("%s: %s", name, hex.EncodeToString(h))
		}
		md5sum := md5.Sum(data)
		sha1sum := sha1.Sum(data)
		sha256sum := sha256.Sum256(data)
		sha512sum := sha512.Sum512(data)
		switch algo {
		case "md5":
			return compute("md5", md5sum[:])
		case "sha1":
			return compute("sha1", sha1sum[:])
		case "sha256":
			return compute("sha256", sha256sum[:])
		case "sha512":
			return compute("sha512", sha512sum[:])
		case "all":
			return strings.Join([]string{
				compute("md5", md5sum[:]),
				compute("sha1", sha1sum[:]),
				compute("sha256", sha256sum[:]),
				compute("sha512", sha512sum[:]),
			}, "\n")
		default:
			return fmt.Sprintf("error: unknown algorithm %q", algo)
		}

	// ── Process control ───────────────────────────────────────────────────────
	case "kill_process":
		pid := int(toFloat(get("pid", 0.0)))
		name := toString(get("name", ""))
		sigName := toString(get("signal", "SIGTERM"))

		sig := nameToSignal(sigName)

		if pid == 0 && name == "" {
			return "error: either pid or name is required"
		}
		if pid == 0 {
			// Resolve name to pid via 'ps'.
			out, err := exec.Command("sh", "-c", fmt.Sprintf("ps -eo pid,comm | grep -m1 ' %s$'", name)).Output()
			if err != nil || len(out) == 0 {
				return fmt.Sprintf("no process named %q found", name)
			}
			fields := strings.Fields(strings.TrimSpace(string(out)))
			if len(fields) == 0 {
				return fmt.Sprintf("no process named %q found", name)
			}
			pid64, err := strconv.ParseInt(fields[0], 10, 32)
			if err != nil {
				return fmt.Sprintf("could not parse pid from: %s", out)
			}
			pid = int(pid64)
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			return fmt.Sprintf("error finding process %d: %v", pid, err)
		}
		if err := proc.Signal(sig); err != nil {
			return fmt.Sprintf("error signaling pid %d: %v", pid, err)
		}
		return fmt.Sprintf("sent %s to pid %d", sigName, pid)

	// ── Service management ────────────────────────────────────────────────────
	case "manage_service":
		action := toString(get("action", ""))
		service := toString(get("service", ""))
		if action == "" || service == "" {
			return "error: action and service are required"
		}
		if shell == nil {
			return "error: no shell session available"
		}
		var cmd string
		if runtime.GOOS == "darwin" {
			cmd = fmt.Sprintf("brew services %s %s 2>/dev/null || launchctl %s gui/$(id -u) %s", action, service, action, service)
		} else {
			cmd = fmt.Sprintf("systemctl %s %s", action, service)
		}
		out, err := shell.RunCapture(cmd)
		if err != nil {
			return fmt.Sprintf("%s\nerror: %v", out, err)
		}
		return out

	case "install_package":
		pkg := toString(get("package", ""))
		mgr := toString(get("manager", ""))
		if pkg == "" {
			return "error: package is required"
		}
		if mgr == "" {
			if runtime.GOOS == "darwin" {
				mgr = "brew"
			} else {
				mgr = "apt"
			}
		}
		if shell == nil {
			return "error: no shell session available"
		}
		var cmd string
		switch mgr {
		case "brew":
			cmd = fmt.Sprintf("brew install %s", pkg)
		case "apt":
			cmd = fmt.Sprintf("apt-get install -y %s", pkg)
		case "yum":
			cmd = fmt.Sprintf("yum install -y %s", pkg)
		case "dnf":
			cmd = fmt.Sprintf("dnf install -y %s", pkg)
		case "pip", "pip3":
			cmd = fmt.Sprintf("%s install %s", mgr, pkg)
		case "npm":
			cmd = fmt.Sprintf("npm install -g %s", pkg)
		case "cargo":
			cmd = fmt.Sprintf("cargo install %s", pkg)
		default:
			return fmt.Sprintf("error: unknown package manager %q", mgr)
		}
		out, err := shell.RunCapture(cmd)
		if err != nil {
			return fmt.Sprintf("%s\nerror: %v", out, err)
		}
		return out

	// ── System info ───────────────────────────────────────────────────────────
	case "get_system_info":
		cat := toString(get("category", "all"))
		return gatherSystemInfo(cat)

	// ── MCP / unknown ─────────────────────────────────────────────────────────
	default:
		if mcp != nil {
			if result, handled := mcp.Dispatch(name, argsJSON); handled {
				return result
			}
		}
		return fmt.Sprintf("error: unknown tool %q", name)
	}
}

// ── Helper functions ──────────────────────────────────────────────────────────

func toFloat(v interface{}) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	}
	return 0
}

func toString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func rot13(r rune) rune {
	switch {
	case r >= 'a' && r <= 'z':
		return 'a' + (r-'a'+13)%26
	case r >= 'A' && r <= 'Z':
		return 'A' + (r-'A'+13)%26
	}
	return r
}

func parsePorts(spec string) ([]int, error) {
	var ports []int
	seen := make(map[int]bool)
	add := func(p int) {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || lo > hi {
				return nil, fmt.Errorf("invalid range %q", part)
			}
			if hi-lo > 65534 {
				return nil, fmt.Errorf("range too large: %q", part)
			}
			for p := lo; p <= hi; p++ {
				add(p)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			add(p)
		}
	}
	return ports, nil
}

type portResult struct {
	port    int
	latency time.Duration
}

func sortResults(results []portResult, less func(a, b portResult) bool) {
	for i := 1; i < len(results); i++ {
		for j := i; j > 0 && less(results[j], results[j-1]); j-- {
			results[j], results[j-1] = results[j-1], results[j]
		}
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func nameToSignal(name string) os.Signal {
	switch strings.ToUpper(name) {
	case "SIGKILL":
		return syscall.SIGKILL
	case "SIGHUP":
		return syscall.SIGHUP
	case "SIGSTOP":
		return syscall.SIGSTOP
	case "SIGCONT":
		return syscall.SIGCONT
	default:
		return syscall.SIGTERM
	}
}

func gatherSystemInfo(category string) string {
	var sb strings.Builder

	run := func(cmd string) string {
		out, _ := exec.Command("sh", "-c", cmd).Output()
		return strings.TrimSpace(string(out))
	}

	all := category == "all"

	if all || category == "os" {
		hostname, _ := os.Hostname()
		fmt.Fprintf(&sb, "**OS**\n")
		fmt.Fprintf(&sb, "  hostname:  %s\n", hostname)
		fmt.Fprintf(&sb, "  goos:      %s/%s\n", runtime.GOOS, runtime.GOARCH)
		if runtime.GOOS == "darwin" {
			fmt.Fprintf(&sb, "  version:   %s\n", run("sw_vers -productVersion"))
			fmt.Fprintf(&sb, "  kernel:    %s\n", run("uname -r"))
		} else if runtime.GOOS == "linux" {
			fmt.Fprintf(&sb, "  kernel:    %s\n", run("uname -r"))
			fmt.Fprintf(&sb, "  distro:    %s\n", run("cat /etc/os-release | grep PRETTY_NAME | cut -d= -f2 | tr -d '\"'"))
		}
		fmt.Fprintf(&sb, "  uptime:    %s\n\n", run("uptime | sed 's/.*up //' | sed 's/,.*//'"))
	}

	if all || category == "cpu" {
		fmt.Fprintf(&sb, "**CPU**\n")
		fmt.Fprintf(&sb, "  cores:     %d logical\n", runtime.NumCPU())
		if runtime.GOOS == "darwin" {
			fmt.Fprintf(&sb, "  model:     %s\n", run("sysctl -n machdep.cpu.brand_string"))
		} else {
			fmt.Fprintf(&sb, "  model:     %s\n", run("grep 'model name' /proc/cpuinfo | head -1 | cut -d: -f2 | xargs"))
		}
		fmt.Fprintf(&sb, "\n")
	}

	if all || category == "memory" {
		fmt.Fprintf(&sb, "**Memory**\n")
		if runtime.GOOS == "darwin" {
			total := run("sysctl -n hw.memsize")
			fmt.Fprintf(&sb, "  total:     %s bytes\n", total)
			fmt.Fprintf(&sb, "  pressure:  %s\n", run("memory_pressure | head -1"))
		} else {
			fmt.Fprintf(&sb, "%s\n", run("free -h"))
		}
		fmt.Fprintf(&sb, "\n")
	}

	if all || category == "disk" {
		fmt.Fprintf(&sb, "**Disk**\n")
		fmt.Fprintf(&sb, "%s\n\n", run("df -h | grep -v tmpfs"))
	}

	if all || category == "network" {
		fmt.Fprintf(&sb, "**Network Interfaces**\n")
		ifaces, _ := net.Interfaces()
		for _, iface := range ifaces {
			addrs, _ := iface.Addrs()
			var addrStrs []string
			for _, a := range addrs {
				addrStrs = append(addrStrs, a.String())
			}
			fmt.Fprintf(&sb, "  %s: %s\n", iface.Name, strings.Join(addrStrs, ", "))
		}
		fmt.Fprintf(&sb, "\n")
	}

	if all || category == "users" {
		fmt.Fprintf(&sb, "**Users**\n")
		fmt.Fprintf(&sb, "%s\n\n", run("who"))
	}

	return strings.TrimRight(sb.String(), "\n")
}

// eventJSON is the shape returned by query_recent_events.
type eventJSON struct {
	Timestamp  string    `json:"timestamp"`
	Type       string    `json:"type"`
	PID        uint32    `json:"pid"`
	PPID       uint32    `json:"ppid"`
	UID        uint32    `json:"uid"`
	Name       string    `json:"name"`
	Path       string    `json:"path,omitempty"`
	Args       []string  `json:"args,omitempty"`
	File       *fileJSON `json:"file,omitempty"`
	Network    *netJSON  `json:"network,omitempty"`
	ReturnCode int32     `json:"return_code,omitempty"`
}

type fileJSON struct {
	Path string `json:"path"`
}

type netJSON struct {
	Src   string `json:"src"`
	Dst   string `json:"dst"`
	Proto string `json:"proto"`
}

func toEventJSON(ev observer.Event) eventJSON {
	j := eventJSON{
		Timestamp:  ev.Timestamp.Format(time.RFC3339),
		Type:       ev.Type.String(),
		PID:        ev.Process.PID,
		PPID:       ev.Process.PPID,
		UID:        ev.Process.UID,
		Name:       ev.Process.Name,
		Path:       ev.Process.Path,
		Args:       ev.Process.Args,
		ReturnCode: ev.ReturnCode,
	}
	if ev.File != nil {
		j.File = &fileJSON{Path: ev.File.Path}
	}
	if ev.Network != nil {
		j.Network = &netJSON{
			Src:   fmt.Sprintf("%s:%d", ev.Network.SrcIP, ev.Network.SrcPort),
			Dst:   fmt.Sprintf("%s:%d", ev.Network.DstIP, ev.Network.DstPort),
			Proto: ev.Network.Proto,
		}
	}
	return j
}
