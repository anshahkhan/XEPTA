"""Tool abstraction for XEPTA.

Each supported security tool is wrapped in a ``Tool`` subclass that knows how
to build a safe command-line, run it, and summarise the output. The ``ToolBox``
registry maps names -> tool instances and enforces the whitelist.
"""

from __future__ import annotations

import shlex
import subprocess
import time
from typing import Optional

from ..models import ToolDef


class Tool:
    """Base class for a wrapped CLI security tool."""

    name = "tool"

    def __init__(self, cfg):
        self.cfg = cfg
        self.definition = ToolDef(name=self.name, description="", purpose="")

    # --- to implement -------------------------------------------------------
    def build_command(self, target: str, args: list[str] | None) -> list[str]:
        raise NotImplementedError

    def summarize(self, target: str, stdout: str) -> str:
        return ""

    def default_timeout(self) -> int:
        return self.cfg.tool_timeout

    # --- shared helpers -----------------------------------------------------
    def find_bin(self, names: list[str]) -> Optional[str]:
        """Locate the tool's executable in PATH (returns None if absent)."""
        import shutil

        for n in names:
            found = shutil.which(n)
            if found:
                return found
        return None

    def run(
        self,
        target: str,
        args: list[str] | None = None,
        timeout: int | None = None,
        dryrun: bool = False,
    ):
        """Execute the tool safely and return a status + output dict.

        Returns a dict compatible with ``ToolCall``.
        """
        command = self.build_command(target, args or [])
        started = time.time()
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
                "summary": "",
                "command": shlex.join(command),
                "binary_found": self.find_bin([self.name]) is not None,
            }

        binary = self.find_bin([self.name])
        if binary is None:
            return {
                "tool": self.name,
                "target": target,
                "args": args or [],
                "status": "failed",
                "exit_code": None,
                "stdout": "",
                "stderr": f"'{self.name}' binary not found on this machine.",
                "duration_s": 0.0,
                "summary": "",
                "command": shlex.join(command),
                "binary_found": False,
            }

        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout or self.default_timeout(),
                check=False,
            )
            out = proc.stdout or ""
            err = proc.stderr or ""
            return {
                "tool": self.name,
                "target": target,
                "args": args or [],
                "status": "ok" if proc.returncode == 0 else "failed",
                "exit_code": proc.returncode,
                "stdout": out,
                "stderr": err,
                "duration_s": round(time.time() - started, 3),
                "summary": self.summarize(target, out),
                "command": shlex.join(command),
                "binary_found": True,
            }
        except subprocess.TimeoutExpired:
            return {
                "tool": self.name,
                "target": target,
                "args": args or [],
                "status": "failed",
                "exit_code": None,
                "stdout": "",
                "stderr": f"Timed out after {timeout or self.default_timeout()}s.",
                "duration_s": round(time.time() - started, 3),
                "summary": "",
                "command": shlex.join(command),
                "binary_found": True,
            }
        except Exception as exc:  # noqa: BLE001 - surface any run error
            return {
                "tool": self.name,
                "target": target,
                "args": args or [],
                "status": "failed",
                "exit_code": None,
                "stdout": "",
                "stderr": f"Execution error: {exc}",
                "duration_s": round(time.time() - started, 3),
                "summary": "",
                "command": shlex.join(command),
                "binary_found": True,
            }