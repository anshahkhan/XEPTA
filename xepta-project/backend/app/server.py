"""XEPTA backend HTTP server (stdlib only).

Serves a small JSON REST API that the Next.js frontend talks to:

  GET  /api/health       -> service status + tool catalog
  GET  /api/tools        -> catalog of available tools
  POST /api/chat         -> {message} -> plan (XAI) + execution results
  POST /api/chat/stream  -> {message} -> SSE live AI decision + step events
  POST /api/run          -> {tool, target, args} -> single tool run
  GET  /api/config       -> runtime config essentials (no secrets beyond key-present flag)

Uses ``http.server.ThreadedHTTPServer`` so concurrent requests are handled.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .config import Config, default_config
from .tools import ToolBox
from .agent import Agent
from .xai import enrich_plan


class XeptaAPIHandler(BaseHTTPRequestHandler):
    server_version = "XEPTA/0.1"

    # --- helpers ------------------------------------------------------------
    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return {}

    def log_message(self, fmt, *args):
        # quieter logs
        pass

    # --- routing ------------------------------------------------------------
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        route = parsed.path
        if route == "/api/health":
            health = dict(self.server.state.health)
            health["tools"] = len(self.server.state.toolbox.catalog())
            self._send_json(200, health)
        elif route == "/api/tools":
            self._send_json(200, self.server.state.toolbox.catalog())
        elif route == "/api/config":
            cfg = self.server.state.config
            self._send_json(
                200,
                {
                    "host": cfg.host,
                    "port": cfg.port,
                    "model": cfg.model,
                    "sandbox_mode": cfg.sandbox_mode,
                    "tool_whitelist": cfg.tool_whitelist,
                    "api_key_configured": bool(cfg.api_key),
                    "provider_url": cfg.provider_base_url,
                    "wsl_distro": cfg.wsl_distro,
                    "execution_runtime": cfg.execution_runtime,
                },
            )
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        route = parsed.path
        body = self._read_body()
        try:
            if route == "/api/chat":
                self._handle_chat(body)
            elif route == "/api/chat/stream":
                self._handle_chat_stream(body)
            elif route == "/api/run":
                self._handle_run(body)
            else:
                self._send_json(404, {"error": "not found"})
        except Exception as exc:  # noqa: BLE001
            self._send_json(500, {"error": str(exc)})

    # --- handlers -----------------------------------------------------------
    def _handle_chat(self, body):
        message = (body.get("message") or "").strip()
        dryrun = bool(body.get("dryrun", False))
        if not message:
            self._send_json(400, {"error": "message is required"})
            return
        agent: Agent = self.server.state.agent
        plan = agent.plan_and_execute(message, dryrun=dryrun)
        plan = enrich_plan(plan, self.server.state.toolbox.catalog())
        self._send_json(200, {"reply": self._reply_text(plan), "plan": plan.to_dict()})

    def _handle_chat_stream(self, body):
        message = (body.get("message") or "").strip()
        dryrun = bool(body.get("dryrun", False))
        if not message:
            self._send_json(400, {"error": "message is required"})
            return

        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

        def _emit_sse(event: dict):
            evt_type = str(event.get("type") or "message")
            payload = f"event: {evt_type}\ndata: {json.dumps(event)}\n\n".encode("utf-8")
            try:
                self.wfile.write(payload)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        try:
            agent: Agent = self.server.state.agent
            plan = agent.plan_and_execute(message, dryrun=dryrun, on_event=_emit_sse)
            plan = enrich_plan(plan, self.server.state.toolbox.catalog())
            _emit_sse({"type": "finished", "reply": self._reply_text(plan), "plan": plan.to_dict()})
        except Exception as exc:  # noqa: BLE001
            _emit_sse({"type": "error", "error": str(exc)})

    def _handle_run(self, body):
        tool = (body.get("tool") or "").strip()
        target = (body.get("target") or "").strip()
        args = body.get("args") or []
        dryrun = bool(body.get("dryrun", False))
        if not tool or not target:
            self._send_json(400, {"error": "tool and target are required"})
            return
        agent: Agent = self.server.state.agent
        call = agent.run_single(tool, target, args)
        if call.status == "denied":
            self._send_json(403, {"error": call.stderr, "call": call.to_dict()})
            return
        self._send_json(200, {"call": call.to_dict()})

    @staticmethod
    def _reply_text(plan) -> str:
        lines = [f"Plan: {plan.intent}"]
        for s in plan.steps:
            pos = (
                "ok"
                if s.status == "ok"
                else "dryrun"
                if s.status == "dryrun"
                else s.status
            )
            lines.append(f"  [{pos}] {s.tool} {s.target} {' '.join(s.args)}")
            if s.summary:
                lines.append(f"       -> {s.summary}")
        return "\n".join(lines)


class ServerState:
    def __init__(self):
        self.config = default_config()
        self.toolbox = ToolBox(self.config)
        self.agent = Agent(self.config, self.toolbox)
        self.tools = self.toolbox.catalog()
        self.health = {
            "status": "ok",
            "version": "0.1.0",
            "agent": "XEPTA-OrbitX",
            "tools": len(self.tools),
            "sandbox_mode": self.config.sandbox_mode,
            "llm_configured": bool(self.config.api_key),
            "provider_model": self.config.model,
            "wsl_distro": self.config.wsl_distro,
            "execution_runtime": self.config.execution_runtime,
        }


def create_server(cfg: Config | None = None):
    state = ServerState()
    handler = XeptaAPIHandler
    httpd = ThreadingHTTPServer((state.config.host, state.config.port), handler)
    httpd.state = state
    return httpd


def main():
    httpd = create_server()
    host, port = httpd.server_address[:2]
    print(f"XEPTA backend listening on http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        httpd.server_close()


if __name__ == "__main__":
    main()