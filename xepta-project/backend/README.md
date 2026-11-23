# XEPTA backend — README

XAI Exploit Planner & Target Assistant — backend service.

Implemented with the **Python standard library only** (no pip packages needed).
It exposes a small JSON REST API that the Next.js frontend consumes, with a
local agent orchestrator, tool-integration adapters, a controllable local
"sandbox" execution layer, and Explainable-AI records.

## Run

```bash
cd backend
python main.py                    # http://127.0.0.1:8737
python main.py --mock             # offline demo mode (deterministic planner)
python main.py --host 0.0.0.0 --port 9000
```

## AI provider (optional)

Set an API key (env var or `config.json`) to use a real LLM for planning:

```bash
export XEPTA_API_KEY=your-openrouter-key
python main.py
```

- Provider URL defaults to OpenRouter `/api/v1/chat/completions`.
- Model defaults to `deepseek/deepseek-chat`.
- Override with `XEPTA_PROVIDER_URL` / `XEPTA_MODEL`.

If no key is set (or a provider call fails), the planner falls back to a
deterministic offline planner so the prototype always works.

## Configuration

Copy `config.example.json` → `config.json` (env vars override it):

| Key | Purpose |
|-----|---------|
| `api_key` | AI provider API key |
| `model` | LLM model id |
| `sandbox_mode` | `restrict` (allow-list only), `dryrun` (never run), `allow` |
| `tool_whitelist` | tools permitted in `restrict` mode |
| `tool_timeout` | seconds before a tool run times out |

## API

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/health` | service + tool count + mode |
| GET | `/api/tools` | available tools + allow-list status |
| GET | `/api/config` | runtime essentials (no secret values) |
| POST | `/api/chat` | `{message, dryrun?}` → plan + execution + XAI |
| POST | `/api/run` | `{tool, target, args?, dryrun?}` → single tool run |

## Safety

`sandbox_mode` is `restrict` by default: only whitelisted tools run, and the
tool adapters build bounded, read-only-oriented commands. `dryrun` disables real
execution. The XAI records flag requests that may need human review. Use only
against systems you are authorized to test.