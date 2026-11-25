"""Open WSL Sandbox Execution & On-Demand Safe Tool Installation for XEPTA.

Allows the XEPTA agent to invoke arbitrary safe reconnaissance/diagnostic tools
installed inside the WSL Linux sandbox (`wsl_run`) and install missing
non-offensive packages via apt (`wsl_install`) with strict safety guardrails.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import time

from .base import Tool, _WSL_BIN_CACHE


_SAFE_APT_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{1,50}$")

_BLOCKED_OFFENSIVE = {
    "john", "john-the-ripper", "hashcat", "medusa", "ncrack",
    "responder", "aircrack-ng",
}

_BLOCKED_SHELL_BINARIES = {
    "socat"
}


def _validate_safe_binary(binary: str, rest: list[str]) -> str | None:
    """Validate that a wsl_run invocation uses an allowed non-offensive diagnostic binary."""
    b = (binary or "").strip().rsplit("/", 1)[-1].lower()
    if not b or not re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,60}", b):
        return f"Blocked by safety policy: invalid binary name '{binary}'."
    if b in _BLOCKED_OFFENSIVE:
        return f"Blocked by safety policy: '{b}' is an offensive/exploitation tool."
    if b in _BLOCKED_SHELL_BINARIES:
        return f"Blocked by safety policy: '{b}' is a restricted shell or system binary."
    for tok in [binary] + list(rest or []):
        s = str(tok)
        if "/mnt/" in s.lower():
            return "Blocked by safety policy: Windows /mnt/ filesystem access is restricted inside WSL sandbox."
    return None


class WSLCustomTool(Tool):
    """Run any safe installed CLI security/diagnostic binary in WSL Ubuntu."""

    name = "wsl_run"
    description = "Run any safe reconnaissance, DNS, TLS, or diagnostic binary inside the WSL sandbox."
    purpose = "Unrestricted safe WSL CLI execution beyond the default 13 adapters."
    source = "wsl-sandbox"
    risk = "low"

    def binary_names(self, command: list[str] | None = None) -> list[str]:
        if command and command[0]:
            return [command[0]]
        return [self.name]

    def recommended_timeout(self, target: str, args: list[str] | None = None) -> int:
        raw = [str(a).lower() for a in (args or [])]
        joined = " ".join(raw)
        if any(k in joined for k in ("subfinder", "ffuf", "feroxbuster", "testssl", "sslyze", "dnsrecon", "amass")):
            return 360
        return 180

    def build_command(self, target: str, args=None):
        raw = [str(a) for a in (args or []) if str(a).strip()]
        if not raw:
            # Fallback to target as binary if no args given
            binary = target.strip()
            rest: list[str] = []
        else:
            binary = raw[0].strip()
            rest = raw[1:]

        cmd = [binary] + rest
        # Append target cleanly if it looks like a host/URL/IP and isn't already in args
        if target and target.strip() != binary and target not in rest and not any(target in r for r in rest):
            cmd.append(target.strip())
        return cmd

    def run(self, target: str, args=None, timeout: int | None = None, dryrun: bool = False):
        command = self.build_command(target, args or [])
        binary = command[0]
        rest = command[1:]
        violation = _validate_safe_binary(binary, rest)
        if violation:
            return self._result(
                target,
                args,
                "denied",
                None,
                "",
                violation,
                time.time(),
                shlex.join(command),
                binary_found=False,
                summary=violation,
                timeout_s=0,
            )
        return super().run(target, args, timeout=timeout, dryrun=dryrun)

    def summarize(self, target: str, stdout: str) -> str:
        lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
        if not lines:
            return f"wsl_run completed for {target} (0 output lines)."
        return f"wsl_run ({target}): {len(lines)} line(s) captured. Sample: {lines[0][:120]}"


class WSLInstallTool(Tool):
    """Install safe reconnaissance or diagnostic packages inside WSL Ubuntu on demand."""

    name = "wsl_install"
    description = "Install a missing reconnaissance/diagnostic apt package inside WSL Ubuntu."
    purpose = "On-demand WSL package provisioning for tools not yet installed."
    source = "wsl-sandbox"
    risk = "medium"

    def recommended_timeout(self, target: str, args: list[str] | None = None) -> int:
        return 240

    def build_command(self, target: str, args=None):
        pkg = target.strip().lower()
        return ["apt-get", "install", "-y", pkg]

    def run(self, target: str, args=None, timeout: int | None = None, dryrun: bool = False):
        started = time.time()
        raw_target = target.strip().lower()
        # If recovery/planner passed a domain as target and the package name in args[0], pick args[0]
        if ("." in raw_target or ":" in raw_target) and args:
            raw_target = str(args[0]).strip().lower()
        elif re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3}", raw_target):
            msg = f"Invalid apt package name '{target}': wsl_install target must be a Linux package name, not a domain or IP."
            return self._result(target, args, "failed", 1, "", msg, started, f"apt-get install -y {target}", False, msg, 0)

        pkg = re.sub(r"[^a-z0-9.+-]", "", raw_target)
        if not pkg or not _SAFE_APT_PKG_RE.fullmatch(pkg):
            msg = f"Invalid apt package name '{target}'."
            return self._result(target, args, "denied", None, "", msg, started, f"apt-get install -y {target}", False, msg, 0)
        if pkg in _BLOCKED_OFFENSIVE:
            msg = f"Blocked by safety policy: '{pkg}' is an offensive/exploitation package."
            return self._result(target, args, "denied", None, "", msg, started, f"apt-get install -y {pkg}", False, msg, 0)

        wsl_prefix = self._wsl_prefix()
        if not wsl_prefix:
            msg = "WSL execution runtime is not configured on this host."
            return self._result(target, args, "failed", None, "", msg, started, f"apt-get install -y {pkg}", False, msg, 0)

        cmd_str = f"apt-get install -y {pkg}"
        timeout_s = max(30, min(300, int(timeout or self.recommended_timeout(pkg, args))))
        if dryrun:
            return self._result(pkg, args, "dryrun", None, "", "", started, cmd_str, True, "", timeout_s)

        distro = getattr(self.cfg, "wsl_distro", "Ubuntu")
        # First check if already installed to avoid wasting time!
        if self.find_bin([pkg]):
            return self._result(
                pkg,
                args,
                "ok",
                0,
                f"Package/binary '{pkg}' is already installed in WSL ({distro}).",
                "",
                started,
                f"which {pkg}",
                True,
                f"'{pkg}' already installed in WSL ({distro}).",
                timeout_s,
            )

        # Install cleanly as root inside WSL (without masking apt-get failures!)
        wsl_exe = wsl_prefix[0]
        install_cmd = [
            wsl_exe,
            "-d",
            distro,
            "-u",
            "root",
            "--",
            "env",
            "DEBIAN_FRONTEND=noninteractive",
            "bash",
            "-c",
            f"apt-get update -qq && apt-get install -y {shlex.quote(pkg)}",
        ]
        try:
            proc = subprocess.run(
                install_cmd,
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
            # Invalidate cache for this binary so next find_bin picks it up
            _WSL_BIN_CACHE.pop((distro, pkg), None)
            ok = proc.returncode == 0
            summary = (
                f"Installed '{pkg}' inside WSL ({distro}) successfully."
                if ok
                else f"Failed to install '{pkg}' inside WSL ({distro})."
            )
            return self._result(pkg, args, "ok" if ok else "failed", proc.returncode, out, err, started, cmd_str, ok, summary, timeout_s)
        except subprocess.TimeoutExpired:
            return self._result(
                pkg,
                args,
                "failed",
                None,
                "",
                f"apt-get install '{pkg}' timed out after {timeout_s}s.",
                started,
                cmd_str,
                False,
                f"Install of '{pkg}' exceeded timeout ({timeout_s}s).",
                timeout_s,
            )


def _validate_sandbox_shell(cmd_str: str) -> str | None:
    """Validate a free-form WSL sandbox command/pipeline against offensive/host rules."""
    low = (cmd_str or "").strip().lower()
    if not low:
        return "Empty wsl_exec command."
    if "/mnt/" in low:
        return "Blocked by safety policy: Windows /mnt/ filesystem access is restricted inside WSL sandbox."
    if "/dev/tcp/" in low or "/dev/udp/" in low or "nc -e" in low or "ncat -e" in low or "mkfifo" in low:
        return "Blocked by safety policy: interactive/reverse shell constructs are prohibited."
    tokens = set(re.findall(r"[a-z0-9_+-]+", low))
    bad_off = tokens & _BLOCKED_OFFENSIVE
    if bad_off:
        return f"Blocked by safety policy: offensive tool(s) {sorted(bad_off)} are prohibited."
    for pat in ("rm -rf", "mkfs", "dd if=", "shutdown", "reboot", "poweroff", "passwd", "useradd", "usermod", ":(){"):
        if pat in low:
            return f"Blocked by safety policy: destructive or system-admin pattern '{pat}' is prohibited."
    return None


class WSLExecTool(Tool):
    """Execute any safe reconnaissance, TLS, DNS, or HTTP inspection command/pipeline in WSL Ubuntu."""

    name = "wsl_exec"
    description = "Execute custom WSL Ubuntu commands, pipes (e.g. openssl s_client | openssl x509), or python3 HTTP/DNS checks in an isolated sandbox."
    purpose = "Flexible full WSL Ubuntu sandbox command execution for complex diagnostics."
    source = "wsl-sandbox"
    risk = "low"

    def recommended_timeout(self, target: str, args: list[str] | None = None) -> int:
        joined = " ".join(str(a) for a in (args or [])).lower()
        if any(k in joined for k in ("nuclei", "nmap", "gobuster", "ffuf", "subfinder", "testssl")):
            return 300
        return 150

    def build_command(self, target: str, args=None):
        parts = [str(a).strip() for a in (args or []) if str(a).strip()]
        raw_cmd = " ".join(parts) if parts else str(target or "").strip()
        wrapped = f"mkdir -p /tmp/xepta_sandbox && cd /tmp/xepta_sandbox && {raw_cmd}"
        return ["bash", "-lc", wrapped]

    def binary_names(self, command: list[str] | None = None) -> list[str]:
        return ["bash"]

    def run(self, target: str, args=None, timeout: int | None = None, dryrun: bool = False):
        parts = [str(a).strip() for a in (args or []) if str(a).strip()]
        raw_cmd = " ".join(parts) if parts else str(target or "").strip()
        violation = _validate_sandbox_shell(raw_cmd)
        if violation:
            return self._result(
                target,
                args,
                "denied",
                None,
                "",
                violation,
                time.time(),
                raw_cmd,
                binary_found=False,
                summary=violation,
                timeout_s=0,
            )
        return super().run(target, args, timeout=timeout, dryrun=dryrun)

    def summarize(self, target: str, stdout: str) -> str:
        lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
        if not lines:
            return f"wsl_exec completed for {target} (0 output lines)."
        return f"wsl_exec ({target}): {len(lines)} output line(s). Sample: {lines[0][:120]}"
