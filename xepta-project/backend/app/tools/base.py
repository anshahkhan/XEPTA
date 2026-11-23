"""Tool abstraction for XEPTA.

Each supported security tool is wrapped in a ``Tool`` subclass that knows how
to build a safe command-line, run it, and summarise the output. The ``ToolBox``
registry maps names -> tool instances and enforces the whitelist.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import time
from typing import Optional

from ..models import ToolDef


class Tool:
    """Base class for a wrapped CLI security tool."""

    name = "tool"
    description = ""
    purpose = ""
    risk = "low"

    def __init__(self, cfg):
        self.cfg = cfg
        self.definition = ToolDef(
            name=self.name,
            description=getattr(self, "description", ""),
            purpose=getattr(self, "purpose", ""),
            risk=getattr(self, "risk", "low"),
        )

    # --- to implement -------------------------------------------------------
    def build_command(self, target: str, args: list[str] | None) -> list[str]:
        raise NotImplementedError

    def summarize(self, target: str, stdout: str) -> str:
        return ""

    def default_timeout(self) -> int:
        return self.cfg.tool_timeout

    # --- shared helpers -----------------------------------------------------
    def _wsl_prefix(self) -> list[str] | None:
        distro = getattr(self.cfg, "wsl_distro", "")
        if not distro:
            return None
        wsl_exe = shutil.which("wsl.exe") or shutil.which("wsl")
        if not wsl_exe:
            return None
        prefix = [wsl_exe, "-d", distro]
        wsl_user = getattr(self.cfg, "wsl_user", "")
        if wsl_user:
            prefix.extend(["-u", wsl_user])
        prefix.append("--")
        return prefix

    def find_bin(self, names: list[str]) -> Optional[str]:
        """Locate the tool's executable in WSL, SSH remote, or local PATH."""
        wsl_prefix = self._wsl_prefix()
        if wsl_prefix:
            for n in names:
                try:
                    probe = subprocess.run(
                        wsl_prefix + ["which", n],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=8,
                        check=False,
                    )
                    resolved = (probe.stdout or "").strip()
                    if probe.returncode == 0 and resolved:
                        return f"wsl://{self.cfg.wsl_distro}{resolved}"
                except Exception:
                    pass

        for n in names:
            found = shutil.which(n)
            if found:
                return found

        if getattr(self.cfg, "ssh_host", None):
            return f"ssh://{self.cfg.ssh_host}:{self.cfg.ssh_port}/{names[0]}"
        return None

    def _result(
        self,
        target: str,
        args: list[str] | None,
        status: str,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        started: float,
        cmd_str: str,
        binary_found: bool = True,
        summary: str | None = None,
    ) -> dict:
        return {
            "tool": self.name,
            "target": target,
            "args": args or [],
            "status": status,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "duration_s": round(time.time() - started, 3),
            "summary": self.summarize(target, stdout) if summary is None else summary,
            "command": cmd_str,
            "binary_found": binary_found,
        }

    def _is_success(self, exit_code: int | None, stdout: str) -> bool:
        if exit_code == 0:
            return True
        if self.name == "ping" and ("packets transmitted" in stdout or "0 received" in stdout):
            return True
        return False

    def _run_subprocess(
        self,
        exec_cmd: list[str],
        cmd_str: str,
        target: str,
        args: list[str] | None,
        timeout_s: int,
        started: float,
        env_label: str,
    ) -> dict:
        try:
            proc = subprocess.run(
                exec_cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
            out = proc.stdout or ""
            err = proc.stderr or ""
            status = "ok" if self._is_success(proc.returncode, out) else "failed"
            return self._result(target, args, status, proc.returncode, out, err, started, cmd_str)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            return self._result(
                target,
                args,
                "failed",
                None,
                out,
                f"Execution timed out after {timeout_s}s in {env_label}.",
                started,
                cmd_str,
                summary=f"{self.name} run exceeded timeout limit ({timeout_s}s).",
            )
        except Exception as exc:  # noqa: BLE001 - surface any run error
            return self._result(
                target,
                args,
                "failed",
                None,
                "",
                f"Execution error ({env_label}): {exc}",
                started,
                cmd_str,
                summary="",
            )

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
        cmd_str = shlex.join(command)
        started = time.time()
        timeout_s = timeout or self.default_timeout()

        if dryrun:
            return self._result(
                target,
                args,
                "dryrun",
                None,
                "",
                "",
                started,
                cmd_str,
                binary_found=self.find_bin([self.name]) is not None,
                summary="",
            )

        # 1. Preferred sandbox: WSL Linux distribution
        wsl_prefix = self._wsl_prefix()
        if wsl_prefix:
            if not self.find_bin([self.name]):
                return self._result(
                    target,
                    args,
                    "failed",
                    None,
                    "",
                    f"'{self.name}' binary not found in WSL ({self.cfg.wsl_distro}).",
                    started,
                    cmd_str,
                    binary_found=False,
                    summary="",
                )
            return self._run_subprocess(
                wsl_prefix + command,
                cmd_str,
                target,
                args,
                timeout_s,
                started,
                f"WSL ({self.cfg.wsl_distro})",
            )

        # 2. Optional remote SSH sandbox (only if explicitly configured)
        if getattr(self.cfg, "ssh_host", None):
            try:
                import paramiko

                ssh = paramiko.SSHClient()
                ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                ssh.connect(
                    hostname=self.cfg.ssh_host,
                    port=self.cfg.ssh_port,
                    username=self.cfg.ssh_user,
                    password=self.cfg.ssh_pass,
                    timeout=8,
                )
                stdin, stdout, stderr = ssh.exec_command(cmd_str, timeout=timeout_s)
                try:
                    stdin.close()
                except Exception:
                    pass
                out = stdout.read().decode(errors="replace")
                err = stderr.read().decode(errors="replace")
                exit_code = stdout.channel.recv_exit_status()
                ssh.close()
                status = "ok" if self._is_success(exit_code, out) else "failed"
                return self._result(target, args, status, exit_code, out, err, started, cmd_str)
            except Exception as exc:
                err_msg = str(exc).strip()
                if not err_msg or "timeout" in type(exc).__name__.lower():
                    err_msg = f"Execution timed out after {timeout_s}s on SSH host."
                return self._result(
                    target,
                    args,
                    "failed",
                    None,
                    "",
                    err_msg,
                    started,
                    cmd_str,
                    summary=f"{self.name} run exceeded timeout limit ({timeout_s}s).",
                )

        # 3. Local host fallback (Linux/macOS or locally installed Windows tools)
        if not shutil.which(self.name):
            return self._result(
                target,
                args,
                "failed",
                None,
                "",
                f"'{self.name}' binary not found on this machine.",
                started,
                cmd_str,
                binary_found=False,
                summary="",
            )

        return self._run_subprocess(
            command,
            cmd_str,
            target,
            args,
            timeout_s,
            started,
            "local host",
        )