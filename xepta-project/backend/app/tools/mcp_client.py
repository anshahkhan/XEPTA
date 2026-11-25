"""Stdlib JSON-RPC 2.0 MCP client and ToolBox adapter for XEPTA."""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ..models import ToolDef


def parse_mcp_args(target: str, args: list[str] | None) -> dict[str, Any]:
    """Convert CLI-style AI args (`--limit 10`, `--severity=HIGH`) into MCP arguments."""
    parsed: dict[str, Any] = {"target": target}
    raw = list(args or [])
    idx = 0
    while idx < len(raw):
        tok = str(raw[idx]).strip()
        if tok.startswith("--"):
            body = tok[2:]
            if "=" in body:
                k, v = body.split("=", 1)
                parsed[k.replace("-", "_")] = _coerce(v)
            elif idx + 1 < len(raw) and not str(raw[idx + 1]).startswith("-"):
                parsed[body.replace("-", "_")] = _coerce(str(raw[idx + 1]))
                idx += 1
            else:
                parsed[body.replace("-", "_")] = True
        idx += 1
    return parsed


def _coerce(value: str) -> Any:
    if value.isdigit():
        return int(value)
    low = value.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return value


class StdioMCPClient:
    """Minimal synchronous JSON-RPC 2.0 MCP client over stdio."""

    def __init__(self, server_name: str, command: list[str]):
        self.server_name = server_name
        self.command = command

    def _communicate(self, requests: list[dict], timeout: int = 30) -> list[dict]:
        payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            self.command,
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        responses: list[dict] = []
        for ln in (proc.stdout or "").splitlines():
            s = ln.strip()
            if not s:
                continue
            try:
                responses.append(json.loads(s))
            except json.JSONDecodeError:
                pass
        if not responses and proc.returncode != 0:
            raise RuntimeError(proc.stderr or f"MCP server exited with code {proc.returncode}")
        return responses

    def list_tools(self, timeout: int = 15) -> list[dict]:
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "xepta-agent", "version": "1.0.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        resps = self._communicate(reqs, timeout=timeout)
        for r in resps:
            if r.get("id") == 2 and "result" in r:
                return r["result"].get("tools", [])
        return []

    def call_tool(self, tool_name: str, arguments: dict, timeout: int = 30) -> dict:
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "xepta-agent", "version": "1.0.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
        ]
        resps = self._communicate(reqs, timeout=timeout)
        for r in resps:
            if r.get("id") == 2:
                if "error" in r:
                    raise RuntimeError(r["error"].get("message", "MCP error"))
                return r.get("result", {})
        raise RuntimeError("No response received from MCP server for tools/call")


class MCPToolAdapter:
    """Wraps an MCP tool to expose the same interface as a CLI ``Tool``."""

    source = "mcp"

    def __init__(self, cfg, client: StdioMCPClient, meta: dict):
        self.cfg = cfg
        self.client = client
        self.name = meta["name"]
        self.description = meta.get("description", "")
        self.input_schema = meta.get("inputSchema") or {}
        self.definition = ToolDef(
            name=self.name,
            description=self.description,
            purpose=f"MCP tool from {client.server_name}",
            risk="low",
        )

    def run(
        self,
        target: str,
        args: list[str] | None = None,
        timeout: int | None = None,
        dryrun: bool = False,
    ) -> dict:
        started = time.time()
        mcp_args = parse_mcp_args(target, args)
        timeout_s = max(15, min(180, int(timeout or (60 if self.name in ("cve_nvd_search", "cisa_kev_check", "crtsh_subdomains") else 35))))
        cmd_str = f"mcp://{self.client.server_name}/{self.name} " + shlex.join(
            f"--{k}={v}" for k, v in mcp_args.items()
        )
        if dryrun:
            return {
                "tool": self.name,
                "target": target,
                "args": args or [],
                "status": "dryrun",
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "duration_s": 0.0,
                "timeout_s": timeout_s,
                "summary": "",
                "command": cmd_str,
                "binary_found": True,
            }

        try:
            res = self.client.call_tool(self.name, mcp_args, timeout=timeout_s)
            chunks = [
                c.get("text", "")
                for c in res.get("content", [])
                if isinstance(c, dict) and c.get("type") == "text"
            ]
            text = "\n".join(chunks).strip()
            is_err = bool(res.get("isError", False))
            summary = str(res.get("summary") or (text.splitlines()[0] if text else ""))
            return {
                "tool": self.name,
                "target": target,
                "args": args or [],
                "status": "failed" if is_err else "ok",
                "exit_code": 1 if is_err else 0,
                "stdout": "" if is_err else text,
                "stderr": text if is_err else "",
                "duration_s": round(time.time() - started, 3),
                "timeout_s": timeout_s,
                "summary": summary,
                "command": cmd_str,
                "binary_found": True,
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "tool": self.name,
                "target": target,
                "args": args or [],
                "status": "failed",
                "exit_code": None,
                "stdout": "",
                "stderr": f"MCP error ({self.client.server_name}): {exc}",
                "duration_s": round(time.time() - started, 3),
                "timeout_s": timeout_s,
                "summary": f"{self.name} MCP call failed.",
                "command": cmd_str,
                "binary_found": True,
            }


def load_builtin_mcp_clients(cfg) -> list[StdioMCPClient]:
    """Build configured stdio MCP clients (defaulting to the built-in Intel MCP)."""
    clients: list[StdioMCPClient] = []
    if getattr(cfg, "mcp_enabled", True):
        intel_script = Path(__file__).resolve().parent.parent / "mcp_servers" / "xepta_intel_mcp.py"
        if intel_script.is_file():
            clients.append(StdioMCPClient("xepta-intel", [sys.executable, str(intel_script)]))
    for name, cmd in getattr(cfg, "mcp_servers", {}).items():
        if isinstance(cmd, list) and cmd:
            clients.append(StdioMCPClient(str(name), [str(x) for x in cmd]))
    return clients
