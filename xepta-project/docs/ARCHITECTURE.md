# XEPTA — Architecture & Design Notes

## Overview

XEPTA (XAI Exploit Planner & Target Assistant) is a desktop-style, AI-assisted
penetration-testing assistant. It plans **authorized** reconnaissance and
vulnerability-assessment steps, explains *why* each step is chosen
(Explainable AI), and executes the supported tools on the local machine through
a controllable, allow-listed "sandbox" layer.

![system view]
```
        +------------------+          +----------------------------+
        |   Next.js UI     |  REST    |          Backend           |
        |  (:3000)         |--------->|  (Python stdlib,  :8737)   |
        |  chat / Agent    |  /api/   |  +-----------------------+  |
        +------------------+  chat    |  | Planner (LLM or mock) |  |
                                      |  |   - intent + steps    |  |
                                      |  | XAI explanation       |  |
                                      |  +-----------------------+  |
                                      |  ToolBox (allow-list)       |
                                      |  Tool adapters              |
                                      |  Local execution layer      |
                                      |  (sandbox: restrict/dryrun) |
                                      +----------------------------+
                                                     |
                                             nmap nikto nuclei whois dig ping host
                                                   (installed on the host)
```

## Modules (backend/app)

| File | Responsibility |
|------|----------------|
| `server.py` | HTTP server (stdlib), routes, CORS |
| `agent.py` | Planner + `Agent.plan_and_execute` orchestrator |
| `config.py` | Config from env + `config.json` |
| `xai.py` | Enriches plans with step rationale + allow-list status |
| `models.py` | Dataclasses: `ToolDef`, `ToolCall`, `XAIRecord`, `Plan`, `Message` |
| `tools/base.py` | `Tool` base: safe command build + bounded run + summary |
| `tools/adapters.py` | Nmap, Nikto, Nuclei, Whois, Dig, Ping, Host adapters |
| `tools/toolbox.py` | Registry + whitelist/sandbox enforcement |

## Planning flow

1. User sends a request (`POST /api/chat`).
2. The planner (real LLM if `XEPTA_API_KEY` set, else a deterministic mock)
   returns a structured plan: `intent`, ordered `steps[{tool,target,args}]`,
   alternatives, confidence, risk notes, human-review flag.
3. For each step, the ToolBox enforces the sandbox policy:
   - `restrict` → only whitelisted tools run; others are `denied`.
   - `dryrun` → nothing runs; every step returns status `dryrun`.
   - `allow` → everything whitelisted runs directly.
4. Results (stdout/stderr/exit/summary) attach to each step.
5. XAI records are attached for trans parency.

## XAI records

Each plan carries an `XAIRecord` with interpretation, confidence, reasoning
per step, alternatives, and a "what it does / why / allow-list status" note per
tool. Requests that look unauthorized (e.g. "hack/steal/credentials") are
flagged `human_review_required`. This keeps the human tester in control.

## Frontend (frontend/)

A Next.js App Router single page: chat thread, plan boxes, expandable raw tool
output, an Explainable-AI panel, a sidebar with the tool allow-list, and a
dry-run toggle. The `lib/api.ts` client talks to the backend at
`http://127.0.0.1:8737` (override with `NEXT_PUBLIC_XEPTA_API_BASE`).

## Packaging

`packaging/package_deb.sh` stages a Debian package: backend under `/opt/xepta`,
a systemd unit `xepta-backend.service`, and a `run-xepta.sh` launcher. See
`packaging/README.md`.