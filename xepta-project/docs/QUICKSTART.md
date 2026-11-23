# XEPTA — Quick Start

## Prerequisites

- Python 3.10+ (backend)
- Node.js 18+ and pnpm (frontend)
- Recommended on Linux/Kali: the security tools themselves
  `sudo apt install nmap nikto nuclei whois dnsutils ping`

## 1. Start the backend

```bash
cd xepta-project/backend
python main.py --mock        # offline demo planner (no API key needed)
# Optional real AI:
#   export XEPTA_API_KEY=<key> ; python main.py
```

Backend listens on **http://127.0.0.1:8737**. Leave it running.

## 2. Start the frontend

```bash
cd xepta-project/frontend
pnpm install
pnpm dev                    # http://localhost:3000
```

Open **http://localhost:3000** and try a suggestion like:
`Scan example.com for open ports with nmap`.

> On a machine without nmap/whois/dig installed, tool steps report
> "binary not found" — the plan + XAI still render fully. On a Linux/Kali box
> with the tools installed you get real output.

## Configuration

- Backend: `xepta-project/backend/config.example.json` → `config.json`
  (or env vars `XEPTA_API_KEY`, `XEPTA_MODEL`, `XEPTA_SANDBOX`).
- Frontend: `xepta-project/frontend/.env.local.example` → `.env.local`
  to change the backend URL.

## Sandbox modes

| Mode | Effect |
|------|--------|
| `restrict` (default) | Only whitelisted tools may run |
| `dryrun` | Never executes; plans + XAI only |
| `allow` | Runs any supported (whitelisted) tool |

The web UI's "Dry-run mode" toggle sets per-request `dryrun`.

## Only test what you own

XEPTA is for **authorized** penetration testing and controlled labs. Its XAI
layer flags suspicious requests for human review. Never run it against systems
you do not have permission to test.