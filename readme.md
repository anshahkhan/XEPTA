# XEPTA - XAI Exploit Planner & Target Assistant

XEPTA is an **Explainable AI (XAI) Penetration Testing & Security Assessment Workbench**. It combines an iterative **ReAct** agent loop, live **Server-Sent Events (SSE)** streaming in a Next.js UI, an allow-listed **WSL Ubuntu** execution sandbox, and a built-in **MCP Security Intelligence** server to plan, explain, and execute authorized reconnaissance and vulnerability-assessment workflows.

---

## Key Features

- **Iterative ReAct Agent (`Observe → Decide → Execute → Observe`)**
  - Plans one step at a time from live telemetry instead of forcing rigid attack chains.
  - Dynamically adapts to discovered ports, banners, and technologies (e.g., selecting targeted `nuclei` CVE flags or correlating NVD/CISA KEV advisories).
  - Performs proactive error recovery (`retry_adjusted`, `raise_timeout`, `pivot_tool`, `install_and_run`, `accept_partial`, and automatic `NXDOMAIN` halts).
  - Falls back cleanly to a deterministic offline planner (`--mock` or when no API key is configured).
- **Live Streaming Workbench UI (`http://localhost:3002`)**
  - Built with Next.js 14 (App Router) and TypeScript, consuming `POST /api/chat/stream` over SSE.
  - Displays live AI reasoning, expandable command output cards, an **XAI Breakdown** (confidence, reasoning, omitted tools, risk notes, and `SCOPE NOTICE` human-review alerts), a tool registry sidebar, and a **Live Sandbox / Dry-Run Mode** toggle.
- **Zero-Dependency Python Backend (`http://127.0.0.1:8737`)**
  - Implemented purely with the Python standard library (`ThreadingHTTPServer`, `urllib`, `json`, `subprocess`) — no external `pip` dependencies required for the primary runtime.
- **23 Integrated Tools Across 3 Layers**
  - **13 Security CLI Adapters (WSL / Linux):** `nmap`, `nikto`, `nuclei`, `whois`, `dig`, `ping`, `host`, `gobuster`, `whatweb`, `wafw00f`, `sslscan`, `traceroute`, `curl`
  - **3 Open WSL Sandbox Tools:**
    - `wsl_run` — invoke safe reconnaissance/diagnostic binaries in WSL Ubuntu
    - `wsl_exec` — run bounded bash pipelines inside the WSL sandbox
    - `wsl_install` — budgeted on-demand `apt` installation for missing safe recon packages
  - **7 Built-in MCP Security Intelligence Tools (`xepta-security-intel`):**
    - `crtsh_subdomains` — passive Certificate Transparency subdomain lookup (`crt.sh` / CertSpotter)
    - `rdap_asn_lookup` — structured RDAP domain registration and IP/ASN ownership lookup
    - `dns_security_audit` — DNS-over-HTTPS audit of SPF, DMARC, CAA, and MX posture
    - `cve_nvd_search` — NVD API v2.0 CVE & CVSS lookup for discovered software versions
    - `cisa_kev_check` — CISA Known Exploited Vulnerabilities (KEV) catalog check
    - `security_headers_grader` — HTTP security-header audit and A–F grading (HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy)
    - `export_assessment_report` — export Markdown or JSON assessment reports to `xepta-project/backend/data/reports/`
- **Safety & Sandbox Guardrails**
  - `sandbox_mode` defaults to `restrict` (whitelist-enforced execution).
  - Supports `dryrun` mode (planning + XAI without executing commands).
  - Blocks offensive/credential-cracking tools (`john`, `hashcat`, `medusa`, `ncrack`, `responder`, `aircrack-ng`, `socat`), restricts `/mnt/` host filesystem access from WSL commands, and flags out-of-scope requests with `human_review_required: true`.

---

## Repository Structure

```text
XEPTA/
├── start_xepta.bat                     # Windows one-click launcher (backend + frontend)
├── start_xepta.sh                      # Linux/macOS launcher (backend + frontend)
├── frontend/                           # Next.js 14 UI (port 3002, SSE streaming)
│   ├── app/                            #   App Router pages & workbench UI
│   └── lib/                            #   API client (SSE + REST) & TypeScript types
├── xepta-project/
│   ├── backend/                        # Active Python stdlib ReAct backend (port 8737)
│   │   ├── main.py                     #   Server entry point
│   │   ├── config.example.json         #   Sample runtime configuration
│   │   ├── app/
│   │   │   ├── server.py               #   HTTP server & REST/SSE routes
│   │   │   ├── agent.py                #   ReAct orchestrator & recovery engine
│   │   │   ├── config.py               #   Env & config.json loader
│   │   │   ├── xai.py                  #   Explainability enrichment
│   │   │   ├── models.py               #   Shared dataclasses
│   │   │   ├── mcp_servers/            #   xepta_intel_mcp.py (JSON-RPC 2.0 stdio MCP)
│   │   │   └── tools/                  #   ToolBox, CLI adapters, MCP client, WSL sandbox
│   │   └── tests/                      #   Unit tests (flag matrix, recovery, WSL guardrails)
│   ├── docs/                           # Architecture & Quickstart notes
│   └── packaging/                      # Debian (.deb) packaging scripts & systemd unit
└── backend/                            # Companion parsers, sanitizer, and schemas
```

---

## Quick Start

### Prerequisites

- **Python 3.10+** (standard library only for `xepta-project/backend`)
- **Node.js 18+** (`npm` or `pnpm`)
- **WSL Ubuntu** (on Windows) or **Linux/Kali** with security tools installed:
  ```bash
  sudo apt update && sudo apt install -y \
    nmap nikto whois dnsutils iputils-ping traceroute curl gobuster whatweb wafw00f sslscan
  ```
  *(Optional: install `nuclei` for template-based CVE scanning; missing safe tools can also be installed on demand via `wsl_install`.)*

### Option 1: Single-Command Launch

**Windows:**
```bat
start_xepta.bat
```

**Linux / macOS:**
```bash
chmod +x start_xepta.sh
./start_xepta.sh
```

Both launchers start:
- Backend API: `http://127.0.0.1:8737`
- Frontend UI: `http://localhost:3002`

### Option 2: Manual Launch

**1. Start the Backend:**
```bash
cd xepta-project/backend
python main.py --mock   # Offline deterministic planner (no API key needed)
# Or with an OpenRouter / OpenAI-compatible key (or via .env):
# export XEPTA_API_KEY="your-api-key"
python main.py
```

**2. Start the Frontend:**
```bash
cd frontend
npm install
npm run dev
```

Open **`http://localhost:3002`** in your browser and try a prompt such as:
> `Find open services and scan for CVEs with nuclei on scanme.nmap.org`

---

## Configuration

The backend loads configuration from environment variables, `.env` files (checked in `xepta-project/backend/.env`, `xepta-project/.env`, and root `.env`), and `xepta-project/backend/config.json` (copy from `config.example.json`). Environment variables take precedence.

| Variable | Default | Description |
|----------|---------|-------------|
| `XEPTA_API_KEY` | `""` | OpenRouter / OpenAI-compatible API key (blank enables offline fallback) |
| `XEPTA_MODEL` | `deepseek/deepseek-chat` | LLM model identifier |
| `XEPTA_PROVIDER_URL` | `https://openrouter.ai/api/v1/chat/completions` | Chat completions endpoint URL |
| `XEPTA_HOST` | `127.0.0.1` | Backend bind host |
| `XEPTA_PORT` | `8737` | Backend listen port |
| `XEPTA_SANDBOX` | `restrict` | Sandbox mode: `restrict` (whitelist), `dryrun` (simulate), or `allow` |
| `XEPTA_WSL_DISTRO` | `Ubuntu` | WSL distribution name used on Windows |
| `XEPTA_TOOL_TIMEOUT` | `300` | Default per-tool timeout in seconds |
| `XEPTA_MCP_ENABLED` | `true` | Enable built-in `xepta-security-intel` MCP tools |
| `NEXT_PUBLIC_XEPTA_API_BASE` | `http://127.0.0.1:8737` | Backend URL used by the Next.js frontend |

---

## Backend API

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Service health status, sandbox mode, and registered tool count |
| `GET` | `/api/tools` | Catalog of all registered tools with source and allow-list status |
| `GET` | `/api/config` | Active runtime configuration (secrets redacted to `api_key_configured`) |
| `POST` | `/api/chat` | `{ "message": "...", "dryrun": false }` → full plan, execution results, and XAI record |
| `POST` | `/api/chat/stream` | `{ "message": "...", "dryrun": false }` → live SSE stream of thoughts, steps, and final plan |
| `POST` | `/api/run` | `{ "tool": "nmap", "target": "scanme.nmap.org", "args": [] }` → single tool execution |

---

## Running Tests

```bash
cd xepta-project/backend
python -m unittest discover -s tests -v
```

---

## Debian Packaging (Linux)

Build a `.deb` package that installs XEPTA under `/opt/xepta` with a `xepta-backend` systemd service:

```bash
bash xepta-project/packaging/package_deb.sh
sudo dpkg -i dist-build/xepta_0.1.0_*.deb
sudo apt -f install
```

---

## Authorized Use Disclaimer

XEPTA is built strictly for **authorized penetration testing, academic security labs, and controlled target evaluation** (e.g., `scanme.nmap.org` or `example.com`). Only test systems you own or have explicit written authorization to assess.
