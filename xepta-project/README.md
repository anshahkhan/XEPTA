# XEPTA — XAI Exploit Planner & Target Assistant

**Team OrbitX · FAST NUCES BSCS Final Year Project**

Project proposal-driven prototype of an AI-powered penetration-testing assistant.
It plans **authorized** reconnaissance / vulnerability-assessment steps against a
target, explains *why* each step is chosen (Explainable AI), and executes the
supported tools through a local, allow-listed sandbox.

Stack (from the proposal, §7):

- **Backend** — Python (standard library only), local agent orchestrator, tool
  integration, local sandbox/command layer, OpenRouter AI provider (optional).
- **Frontend** — Next.js (TypeScript) desktop-style chat UI with Agent Mode,
  tool-result panels, and Explainable-AI panels.
- **Tools** — Nmap, Nikto, Nuclei, Whois, Dig, Ping, Host.
- **Packaging** — designed as a Debian (.deb) Linux app.

## Repository layout

```
xepta-project/
├── backend/              # Python backend (stdlib), REST API on :8737
│   ├── app/
│   │   ├── server.py     #   HTTP server + routes
│   │   ├── agent.py      #   planner + executor orchestration
│   │   ├── planner logic in agent.py / mock path
│   │   ├── config.py     #   env + config.json handling
│   │   ├── xai.py        #   explainability enrichment
│   │   ├── models.py     #   dataclasses shared by API
│   │   └── tools/        #   nmap/nikto/nuclei/whois/dig/ping/host adapters
│   ├── main.py           # entry point
│   └── config.example.json
├── frontend/             # Next.js UI (App Router) on :3000
│   ├── app/              #   page.tsx (chat UI), layout, error/not-found
│   ├── lib/              #   api.ts, types.ts
│   └── package.json
└── packaging/            # Debian packaging scripts + service unit (see docs)
```

## Quick start

### 1. Backend

```bash
cd backend
python main.py --mock          # offline demo mode (no API key needed)
# or with an AI provider key:
#   export XEPTA_API_KEY=<key>   (optional, enable real LLM planning)
python main.py
```

Serves `http://127.0.0.1:8737`.

### 2. Frontend

```bash
cd frontend
pnpm install
pnpm dev                      # http://localhost:3002
```

Open http://localhost:3002 and send a message like
`scan example.com with nmap and whois`.

> If running on a Windows dev box (no nmap/whois/dig installed), tool runs report
> `binary not found` — the plan/XAI still demonstrate the full flow. Install the
> tools (`sudo apt install nmap nikto nuclei whois dnsutils`) on a Linux/Kali
> target to see real output.

## Safety

- Sandbox defaults to `restrict`: only the allow-list of tools may run.
- `dryrun` disables actual execution entirely (default in the UI).
- Each planned step carries an XAI rationale; requests that look unauthorized get
  flagged for human review.
- Use only against systems you own or are authorized to test.

See `backend/README.md` and `docs/` for the full API and design notes.