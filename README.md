# Strix Claude Code

AI-powered penetration testing using the Claude CLI tool. This is a companion to [Strix](https://github.com/usestrix/strix) that lets you run security assessments using the Claude CLI instead of direct API calls.

## Overview

Strix Claude Code provides:
- **TUI Dashboard**: Terminal UI for managing multiple scans
- A Docker sandbox with Kali Linux and comprehensive security tools
- MCP (Model Context Protocol) server exposing pen testing tools to Claude
- System prompts optimized for security assessment
- Interactive sessions with Claude for guided penetration testing

## Prerequisites

1. **Docker**: Install and run Docker Desktop
2. **Claude CLI**: Install and authenticate
   ```bash
   npm install -g @anthropic-ai/claude-cli
   claude login
   ```
3. **Python 3.11+**: Required for the wrapper
4. **screen**: Required for TUI (usually pre-installed on Linux/macOS)
   ```bash
   # Ubuntu/Debian
   sudo apt install screen
   # macOS
   brew install screen
   ```

## Installation

```bash
cd strix-claude-code
pip install -e .
```

## Quick Start: TUI Dashboard

The easiest way to use Strix Claude Code is through the TUI (Terminal User Interface):

```bash
strix-claude-tui
```

This launches an interactive dashboard where you can:
- Start new scans with a guided wizard
- View all running and completed scans
- Attach to running scans to watch Claude work
- View scan logs and details
- Stop or delete scans

### TUI Commands

| Key | Action |
|-----|--------|
| `n` | New scan - launch the scan wizard |
| `a <num>` | Attach to a running scan (e.g., `a 1`) |
| `v <num>` | View scan details and logs |
| `s <num>` | Stop a running scan |
| `d <num>` | Delete a scan |
| `r` | Refresh the scan list |
| `q` | Quit the TUI |

When attached to a scan, press `Ctrl+A` then `D` to detach and return to the TUI.

## CLI Usage

For direct command-line usage without the TUI:

### Basic Usage

```bash
# Full penetration test on a target
strix-claude-cli -t https://example.com

# Quick scan for CI/CD
strix-claude-cli -t https://example.com -m quick

# Standard scan with custom instructions
strix-claude-cli -t https://example.com -m standard --instruction "Focus on authentication bypass"
```

### Options

```
-t, --target          Target URL, domain, IP, or local path (required, can specify multiple)
-m, --scan-mode       Scan mode: quick, standard, deep (default: deep)
-o, --output          Output file for vulnerability report (default: ~/strix_report_<timestamp>.md)
--instruction         Custom instructions for the scan
--instruction-file    File containing custom instructions
--image               Custom Docker sandbox image
--keep-container      Keep container running after scan
-v, --verbose         Verbose output
```

### Multiple Targets

You can scan multiple targets (URLs, domains, local code) in a single session:

```bash
# Scan a web app and its source code (whitebox + blackbox)
strix-claude-cli -t https://myapp.com -t ./myapp-source

# Scan multiple endpoints
strix-claude-cli -t https://api.example.com -t https://admin.example.com

# Clone and scan a GitHub repo
strix-claude-cli -t https://github.com/user/repo -m deep
```

### Scan Modes

- **quick**: Fast assessment for CI/CD. Basic scans, critical vulns only.
- **standard**: Balanced coverage. Automated + targeted manual testing.
- **deep**: Exhaustive assessment. Full reconnaissance, comprehensive testing, vulnerability chaining.

## How It Works

1. **Sandbox Setup**: Starts a Docker container with Kali Linux and security tools
2. **MCP Server**: Exposes penetration testing tools via Model Context Protocol
3. **Claude CLI**: Runs Claude with the MCP tools and pen testing system prompt
4. **Interactive Session**: You interact with Claude, which uses the tools autonomously

## Available Tools

Claude has access to these tools in the sandbox:

### Terminal Execution
- `terminal_execute`: Run shell commands (nmap, nuclei, sqlmap, ffuf, etc.)

### Python Execution
- `python_execute`: Run custom Python scripts for exploits and automation

### Browser Control
- `browser_action`: Control Playwright browser for web testing

### HTTP Proxy (Caido)
- `list_requests`: View captured HTTP traffic
- `view_request`: Inspect request/response details
- `send_request`: Send custom HTTP requests
- `repeat_request`: Modify and replay requests

### File Operations
- `file_edit`: Read/write files in /workspace

### Reporting
- `create_vulnerability_report`: Document confirmed vulnerabilities

## Sandbox Environment

The Docker sandbox includes:

**Reconnaissance & Scanning:**
- nmap, subfinder, httpx, gospider, katana

**Vulnerability Scanning:**
- nuclei, sqlmap, zaproxy, wapiti, trivy

**Fuzzing & Discovery:**
- ffuf, dirsearch, arjun

**Code Analysis:**
- semgrep, bandit, trufflehog

**Specialized:**
- jwt_tool, wafw00f, interactsh-client

## Example Session

```bash
$ strix-claude-cli -t https://vulnerable-app.example.com -m deep

Strix Claude Code - Penetration Testing
Target: https://vulnerable-app.example.com
Scan Mode: deep
Custom Instructions: No

Starting Docker sandbox...
Sandbox ready!
  Container: strix-claude-cli-scan-abc123
  Tool server: http://127.0.0.1:54321

Starting Claude CLI...
============================================================

# Claude takes over here, running tools autonomously:
# - Runs nmap for port scanning
# - Uses nuclei for vulnerability scanning
# - Tests for SQL injection with sqlmap
# - Fuzzes parameters with ffuf
# - Creates vulnerability reports for findings

============================================================
Scan session ended.
Sandbox stopped.
```

## Tips

1. **Use the TUI**: The TUI dashboard is the easiest way to manage scans
2. **Be specific**: Provide clear targets and instructions
3. **Let it work**: Claude will run many steps autonomously
4. **Check reports**: Vulnerability reports are saved to your home directory (or custom path with `-o`)
5. **Keep container**: Use `--keep-container` to examine findings after the session
6. **Whitebox testing**: Point to local source code for deeper analysis (`-t ./your-code`)

## Troubleshooting

### Docker not found
Make sure Docker Desktop is installed and running.

### Claude CLI not found
Install with: `npm install -g @anthropic-ai/claude-cli`

### Container fails to start
Check if the strix sandbox image is available:
```bash
docker pull ghcr.io/usestrix/strix-sandbox:1.3.0
```

### Sandbox image compatibility
The default image is `ghcr.io/usestrix/strix-sandbox:1.3.0`. Strix 1.x images no
longer bundle an in-container tool server, so this wrapper ships a self-contained,
stdlib-only shim (`sandbox_tool_server.py`) that is copied into the container at
startup. `Sandbox._initialize_container` auto-detects the image generation, so the
older `0.1.x` images still work if you pin one with `--image` / `STRIX_IMAGE`.

### Tools not responding
The tool server inside the container may need more time to start. Try running with `-v` for verbose output.

## Security Considerations

This tool runs Claude autonomously (`--dangerously-skip-permissions`) against real targets,
including ones it doesn't control the content of. Keep the following in mind:

- **Run it on a disposable host.** The orchestrating `claude` process runs on your machine, not
  inside the Docker sandbox - only `terminal_execute`/`python_action`/`browser_action`/the proxy
  tools are confined to the container. If a scanned target manages to prompt-inject the agent
  (e.g. via page content it reads back), the agent still has its normal host-side tools available
  to act on it. Don't run this on a machine holding credentials, source code, or data you can't
  afford to expose, and expect it to inherit your full shell environment (`os.environ`) as-is.
- **Don't use `--mount-docker` unless you need container/image scanning.** It mounts
  `/var/run/docker.sock` read-write into the sandbox, which is equivalent to giving the sandbox
  root on the Docker host. Combine this with the point above: only turn it on when the whole scan
  is already happening on a disposable VM/CI runner.
- **Network exposure**: the Caido proxy and tool-server ports are now published on `127.0.0.1`
  only when using a local Docker daemon (they widen to all interfaces automatically if you point
  `DOCKER_HOST` at a remote engine, since that's required for them to be reachable at all in that
  setup). The tool-server is bearer-token protected regardless.
- **Scope your target.** As with any pen testing tool, only point this at systems you're
  authorized to test.

## Credits

Based on [Strix](https://github.com/usestrix/strix) by OmniSecure Labs.

## Citation

If you use Strix Claude Code in your research or work, please cite it. GitHub's **"Cite this repository"** button (from [`CITATION.cff`](CITATION.cff)) gives APA and BibTeX, or use:

```bibtex
@software{hastings_strix_claude_code,
  author  = {Hastings, Thomas},
  title   = {{Strix Claude Code: AI-Powered Penetration Testing with the Claude CLI}},
  year    = {2026},
  version = {1.1.0},
  url     = {https://github.com/tghastings/strix-claude-code}
}
```

> Hastings, T. (2026). *Strix Claude Code: AI-Powered Penetration Testing with the Claude CLI* (Version 1.1.0) [Computer software]. https://github.com/tghastings/strix-claude-code

Please also cite [Strix](https://github.com/usestrix/strix) by OmniSecure Labs, which this project builds on.
