"""Tool registry / ToolBox for XEPTA.

Registers every supported tool, enforces the configuration whitelist, and gives
the planner a simple interface to list and run tools safely.
"""

from __future__ import annotations

from .adapters import (
    NmapTool,
    NiktoTool,
    NucleiTool,
    WhoisTool,
    DigTool,
    PingTool,
    HostTool,
    GobusterTool,
    WhatWebTool,
    Wafw00fTool,
    SslscanTool,
    TracerouteTool,
    CurlTool,
)
from .mcp_client import MCPToolAdapter, load_builtin_mcp_clients
from .wsl_sandbox import WSLCustomTool, WSLExecTool, WSLInstallTool

_BUILTIN_TOOLS = {
    "nmap": NmapTool,
    "nikto": NiktoTool,
    "nuclei": NucleiTool,
    "whois": WhoisTool,
    "dig": DigTool,
    "ping": PingTool,
    "host": HostTool,
    "gobuster": GobusterTool,
    "whatweb": WhatWebTool,
    "wafw00f": Wafw00fTool,
    "sslscan": SslscanTool,
    "traceroute": TracerouteTool,
    "curl": CurlTool,
    "wsl_run": WSLCustomTool,
    "wsl_exec": WSLExecTool,
    "wsl_install": WSLInstallTool,
}


class ToolBox:
    def __init__(self, cfg):
        self.cfg = cfg
        self._tools: dict[str, object] = {}
        self.mcp_errors: list[str] = []
        for name, cls in _BUILTIN_TOOLS.items():
            self._tools[name] = cls(cfg)
        self._register_mcp_tools()

    def _register_mcp_tools(self) -> None:
        for client in load_builtin_mcp_clients(self.cfg):
            try:
                for meta in client.list_tools():
                    name = meta.get("name")
                    if name and name not in self._tools:
                        self._tools[name] = MCPToolAdapter(self.cfg, client, meta)
            except Exception as exc:  # noqa: BLE001
                self.mcp_errors.append(f"{client.server_name}: {exc}")

    def is_allowed(self, name: str) -> bool:
        return name in self.cfg.tool_whitelist

    def has(self, name: str) -> bool:
        return name in self._tools

    def get(self, name: str):
        return self._tools.get(name)

    def names(self) -> list[str]:
        return list(self._tools.keys())

    def catalog(self) -> list[dict]:
        out = []
        for name, tool in self._tools.items():
            d = tool.definition
            out.append(
                {
                    "name": name,
                    "description": d.description,
                    "purpose": d.purpose,
                    "allowed": self.is_allowed(name),
                    "risk": d.risk,
                    "source": getattr(tool, "source", "wsl"),
                }
            )
        return out

    def run(
        self,
        name: str,
        target: str,
        args=None,
        dryrun: bool = False,
        timeout=None,
    ):
        """Run a tool, enforcing whitelist and configured sandbox mode.

        Returns a dict compatible with ``ToolCall.to_dict()`` plus a ``denied``
        flag reason when not allowed.
        """
        if not self.has(name):
            return {
                "tool": name,
                "target": target,
                "args": args or [],
                "status": "denied",
                "exit_code": None,
                "stdout": "",
                "stderr": f"Unsupported tool '{name}'.",
                "duration_s": 0.0,
                "summary": "",
                "command": "",
                "binary_found": False,
                "reason": "unsupported tool",
            }
        if not self.is_allowed(name) and self.cfg.sandbox_mode == "restrict":
            return {
                "tool": name,
                "target": target,
                "args": args or [],
                "status": "denied",
                "exit_code": None,
                "stdout": "",
                "stderr": (
                    f"Tool '{name}' is not on the configured allow-list "
                    f"({', '.join(self.cfg.tool_whitelist)})."
                ),
                "duration_s": 0.0,
                "summary": "",
                "command": "",
                "binary_found": None,
                "reason": "not in whitelist",
            }
        tool = self._tools[name]
        if dryrun or self.cfg.sandbox_mode == "dryrun":
            result = tool.run(target, args, dryrun=True)
            result["status"] = "dryrun"
            result["reason"] = "sandbox dryrun mode (execution disabled)"
            return result
        return tool.run(target, args, timeout=timeout)