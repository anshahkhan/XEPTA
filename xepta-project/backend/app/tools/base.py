"""Tool abstraction for XEPTA.

Each supported security tool is wrapped in a ``Tool`` subclass that knows how
to build a safe command-line, run it, and summarise the output. The ``ToolBox``
registry maps names -> tool instances and enforces the whitelist.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import time
from typing import Optional

from ..models import ToolDef

_WSL_BIN_CACHE: dict[tuple[str, str], str] = {}

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _clean_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences and resolve carriage-return progress lines."""
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    lines: list[str] = []
    for raw_line in cleaned.split("\n"):
        if "\r" in raw_line:
            parts = [p for p in raw_line.split("\r") if p != ""]
            raw_line = parts[-1] if parts else ""
        lines.append(raw_line.rstrip())
    # Collapse runs of >2 blank lines
    out_lines: list[str] = []
    blanks = 0
    for ln in lines:
        if ln == "":
            blanks += 1
            if blanks <= 1:
                out_lines.append(ln)
        else:
            blanks = 0
            out_lines.append(ln)
    return "\n".join(out_lines).strip()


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

    def recommended_timeout(self, target: str, args: list[str] | None = None) -> int:
        """Return an adaptive timeout budget (seconds) suited for this tool and flags."""
        return self.default_timeout()

    def clean_stdout(self, stdout: str) -> str:
        return _clean_terminal_text(stdout)

    def clean_stderr(self, stderr: str, stdout: str) -> str:
        """Allow adapters to suppress benign tool warnings surfaced on stderr."""
        return _clean_terminal_text(stderr)

    def default_timeout(self) -> int:
        return max(30, min(900, int(getattr(self.cfg, "tool_timeout", 300) or 300)))

    def binary_names(self, command: list[str] | None = None) -> list[str]:
        return [self.name]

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
            distro = getattr(self.cfg, "wsl_distro", "")
            for n in names:
                cached = _WSL_BIN_CACHE.get((distro, n))
                if cached:
                    return cached
                try:
                    probe = subprocess.run(
                        wsl_prefix + ["which", n],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=15,
                        check=False,
                    )
                    resolved = (probe.stdout or "").strip()
                    if probe.returncode == 0 and resolved:
                        uri = f"wsl://{distro}{resolved}"
                        _WSL_BIN_CACHE[(distro, n)] = uri
                        return uri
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
        timeout_s: int | None = None,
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
            "timeout_s": timeout_s,
            "summary": self.summarize(target, stdout) if summary is None else summary,
            "command": cmd_str,
            "binary_found": binary_found,
        }

    def _is_success(self, exit_code: int | None, stdout: str, stderr: str = "") -> bool:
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
            out = self.clean_stdout(proc.stdout or "")
            err = self.clean_stderr(_clean_terminal_text(proc.stderr or ""), out)
            status = "ok" if self._is_success(proc.returncode, out, err) else "failed"
            return self._result(
                target,
                args,
                status,
                proc.returncode,
                out,
                err,
                started,
                cmd_str,
                timeout_s=timeout_s,
            )
        except subprocess.TimeoutExpired as exc:
            out_raw = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_raw = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            out = self.clean_stdout(out_raw)
            err_clean = _clean_terminal_text(err_raw)
            err_msg = f"Execution timed out after {timeout_s}s in {env_label}."
            if err_clean:
                err_msg = f"{err_clean}\n{err_msg}"
            return self._result(
                target,
                args,
                "failed",
                None,
                out,
                err_msg,
                started,
                cmd_str,
                summary=f"{self.name} run exceeded dynamic timeout budget ({timeout_s}s).",
                timeout_s=timeout_s,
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
                timeout_s=timeout_s,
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
        rec_timeout = self.recommended_timeout(target, args or [])
        raw_timeout = max(rec_timeout, int(timeout)) if timeout is not None else rec_timeout
        timeout_s = max(30, min(900, int(raw_timeout)))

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
                binary_found=self.find_bin(self.binary_names(command)) is not None,
                summary="",
                timeout_s=timeout_s,
            )

        # 1. Preferred sandbox: WSL Linux distribution
        wsl_prefix = self._wsl_prefix()
        if wsl_prefix:
            bins = self.binary_names(command)
            if not self.find_bin(bins):
                return self._result(
                    target,
                    args,
                    "failed",
                    None,
                    "",
                    f"'{bins[0]}' binary not found in WSL ({self.cfg.wsl_distro}).",
                    started,
                    cmd_str,
                    binary_found=False,
                    summary=f"'{bins[0]}' is not installed in WSL.",
                    timeout_s=timeout_s,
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