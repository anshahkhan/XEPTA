# XEPTA backend

XAI Exploit Planner & Target Assistant — backend service.

Implemented with the **Python standard library only** (no pip packages needed).
It exposes a small JSON REST API that the Next.js frontend consumes.

## Run

```bash
cd backend
python main.py              # starts on http://127.0.0.1:8737
```

Options:

- `--mock` — run in offline/demo mode (deterministic planner, no AI API key).
- `--host 0.0.0.0 --port 9000` — bind other host/port.

## AI provider (optional)

To use a real LLM, set an API key either via an environment variable or by
copying `config.example.json` → `config.json` and filling `api_key`:

```bash
export XEPTA_API_KEY=your-openrouter-key   # Linux/macOS
# or on Windows PowerShell:
# $env:XEPTA_API_KEY="your-openrouter-key"
```

The provider endpoint defaults to OpenRouter
(`https://openrouter.ai/api/v1/chat/completions`) and the default model to
`deepseek/deepseek-chat`. Override with `XEPTA_PROVIDER_URL` / `XEPTA_MODEL`.

If no key is configured (or the provider call fails), the planner falls back to
a deterministic offline planner so the prototype always works.

## Configuration

`config.example.json` → `config.json`:

| Key | Purpose |
|-----|---------|
| `api_key` | AI provider API key |
| `model` | LLM model id |
| `sandbox_mode` | `restrict` (allow-list only), `dryrun` (never really run), `allow` |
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

`sandbox_mode` is `restrict` by default: only whitelisted tools are permitted,
and the tool adapters build bounded, read-only oriented commands. Set it to
`dryrun` to disable actual execution entirely. The XAI records flag requests
that may need human review. Use only against systems you are authorized to test.