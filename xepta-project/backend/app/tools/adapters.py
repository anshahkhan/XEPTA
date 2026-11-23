"""Concrete security-tool adapters for XEPTA."""

from __future__ import annotations

import re

from .base import Tool


def _ensure_http_url(target: str, default_scheme: str = "https") -> str:
    if target.startswith(("http://", "https://")):
        return target
    return f"{default_scheme}://{target}"


def _strip_flag_with_value(raw_args: list[str], flag: str, targets: tuple[str, ...]) -> list[str]:
    """Remove occurrences of `flag` (and its immediately following value) plus bare target duplicates."""
    cleaned: list[str] = []
    skip_next = False
    for idx, tok in enumerate(raw_args):
        if skip_next:
            skip_next = False
            continue
        if tok == flag:
            if idx + 1 < len(raw_args) and not raw_args[idx + 1].startswith("-"):
                skip_next = True
            continue
        if tok in targets:
            continue
        cleaned.append(tok)
    return cleaned


class NmapTool(Tool):
    name = "nmap"
    description = "Network and service reconnaissance / port scanning."

    def build_command(self, target, args=None):
        a = list(args or ["-sV", "--open"])
        if not any(t in a for t in ("-T1", "-T2", "-T3", "-T4", "-T5")):
            a = ["-T4"] + a
        return ["nmap"] + a + [target]

    def summarize(self, target, stdout):
        lines = [ln for ln in stdout.splitlines() if ln.strip()]
        ports = [ln.strip() for ln in lines if "/tcp" in ln or "/udp" in ln]
        summary = f"nmap run against {target}: {len(ports)} open ports found."
        if ports:
            summary += " " + ", ".join(ports[:5])
        return summary


class NiktoTool(Tool):
    name = "nikto"
    description = "Web-server security assessment."

    def build_command(self, target, args=None):
        clean_target = target.replace("http://", "").replace("https://", "").strip("/")
        raw_args = list(args or [])
        a = []
        skip_next = False
        for idx, tok in enumerate(raw_args):
            if skip_next:
                skip_next = False
                continue
            if tok == "-h":
                if idx + 1 < len(raw_args) and not raw_args[idx + 1].startswith("-"):
                    skip_next = True
                continue
            if tok in (target, clean_target):
                continue
            a.append(tok)

        cmd = ["nikto", "-h", clean_target] + a
        if target.startswith("https://") and "-ssl" not in cmd:
            cmd.append("-ssl")
        if not any(k in cmd for k in ("-maxtime", "-m")):
            cmd.extend(["-maxtime", "35s"])
        if not any(k in cmd for k in ("-Tuning", "-T")):
            cmd.extend(["-Tuning", "1,2,b", "-timeout", "4"])
        return cmd

    def summarize(self, target, stdout):
        vulns = [ln for ln in stdout.splitlines() if "+ " in ln]
        summary = f"nikto scan of {target}: {len(vulns)} findings."
        if vulns:
            summary += " " + "; ".join(v.strip()[2:] for v in vulns[:3])
        return summary


class NucleiTool(Tool):
    name = "nuclei"
    description = "Template-based vulnerability detection."

    def build_command(self, target, args=None):
        u_target = (
            target
            if (target.startswith("http://") or target.startswith("https://"))
            else f"https://{target}"
        )
        raw_args = list(args or ["-silent"])
        a = []
        skip_next = False
        for idx, tok in enumerate(raw_args):
            if skip_next:
                skip_next = False
                continue
            if tok == "-u":
                if idx + 1 < len(raw_args) and not raw_args[idx + 1].startswith("-"):
                    skip_next = True
                continue
            if tok in (target, u_target):
                continue
            a.append(tok)

        if "-silent" not in a:
            a.append("-silent")
        if "-duc" not in a:
            a.append("-duc")
        if not any(k in a for k in ("-tags", "-t")):
            a.extend(["-t", "http/technologies/"])
        if "-timeout" not in a:
            a.extend(["-timeout", "4"])
        if "-retries" not in a:
            a.extend(["-retries", "0"])
        if "-mhe" not in a and "-max-host-error" not in a:
            a.extend(["-mhe", "3"])
        if "-rate-limit" not in a:
            a.extend(["-rate-limit", "150"])
        return ["nuclei"] + a + ["-u", u_target]

    def summarize(self, target, stdout):
        findings = [ln for ln in stdout.splitlines() if ln.strip() and "[" in ln]
        summary = f"nuclei scan of {target}: {len(findings)} template match(es)."
        return summary


class WhoisTool(Tool):
    name = "whois"
    description = "Domain and registration information gathering."

    def build_command(self, target, args=None):
        return ["whois"] + (args or []) + [target]

    def summarize(self, target, stdout):
        lines = stdout.splitlines()
        keys = [
            "Registrar:",
            "Creation Date:",
            "Registrant Name:",
            "Name Server:",
        ]
        found = []
        for ln in lines:
            for k in keys:
                if ln.strip().startswith(k):
                    found.append(ln.strip())
        summary = f"whois for {target}: {len(found)} registration fields parsed."
        if found:
            summary += " " + " | ".join(found[:4])
        return summary


class DigTool(Tool):
    name = "dig"
    description = "DNS reconnaissance and analysis."

    def build_command(self, target, args=None):
        # Expand bare or ANY queries into A, MX, NS, TXT so WSL/RFC8482 resolvers never stall.
        raw_args = list(args or [])
        record_types = {"A", "AAAA", "MX", "NS", "TXT", "ANY", "SOA", "CNAME", "PTR"}
        records = [t for t in raw_args if t.upper() in record_types]
        flags = [t for t in raw_args if t.upper() not in record_types and t != target]
        if not any(f.startswith("+time") for f in flags):
            flags.extend(["+time=4", "+tries=2"])

        if not records or (len(records) == 1 and records[0].upper() == "ANY"):
            queries = [target, "A", target, "MX", target, "NS", target, "TXT"]
            return ["dig"] + flags + queries
        return ["dig"] + flags + records + [target]

    def summarize(self, target, stdout):
        answers = []
        in_answer = False
        for ln in stdout.splitlines():
            s = ln.strip()
            if s.startswith(";; ANSWER SECTION:"):
                in_answer = True
                continue
            if in_answer:
                if not s or s.startswith(";"):
                    in_answer = False
                    continue
                answers.append(s)
        summary = f"dig DNS lookup for {target}: {len(answers)} answer line(s)."
        if answers:
            summary += " " + " ; ".join(a.split()[-1] for a in answers[:4])
        return summary


class PingTool(Tool):
    name = "ping"
    description = "Host reachability check (ICMP)."

    def build_command(self, target, args=None):
        # -c 3 for a bounded count; on Windows flag is -n, but target is Linux
        a = args or ["-c", "3"]
        return ["ping"] + a + [target]

    def summarize(self, target, stdout):
        if "0 received" in stdout or "100% packet loss" in stdout:
            return f"ping {target}: no reply (host unreachable or dropping ICMP)."
        if "bytes from" in stdout or "received" in stdout:
            return f"ping {target}: host is reachable and responding to ICMP."
        return f"ping {target}: check completed."


class HostTool(Tool):
    name = "host"
    description = "Simple DNS lookup tool."

    def build_command(self, target, args=None):
        return ["host"] + (args or []) + [target]

    def summarize(self, target, stdout):
        lines = [ln for ln in stdout.splitlines() if ln.strip()]
        return f"host lookup for {target}: {len(lines)} record(s)."


class GobusterTool(Tool):
    name = "gobuster"
    description = "Web directory and hidden endpoint enumeration."

    _DEFAULT_WORDLIST = "/usr/share/wordlists/xepta-common.txt"

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="http")
        raw_args = list(args or [])
        if raw_args and raw_args[0] == "dir":
            raw_args = raw_args[1:]
        a = _strip_flag_with_value(raw_args, "-u", (target, u_target))
        a = _strip_flag_with_value(a, "--url", (target, u_target))
        a = _strip_flag_with_value(a, "-w", ())
        a = _strip_flag_with_value(a, "--wordlist", ())
        for flag in ("-q", "--no-progress", "--no-color"):
            if flag not in a:
                a.append(flag)
        if "-t" not in a and "--threads" not in a:
            a.extend(["-t", "15"])
        if "--timeout" not in a:
            a.extend(["--timeout", "5s"])
        return ["gobuster", "dir", "-u", u_target, "-w", self._DEFAULT_WORDLIST] + a

    def summarize(self, target, stdout):
        hits = [ln.strip() for ln in stdout.splitlines() if "(Status:" in ln]
        summary = f"gobuster dir scan of {target}: {len(hits)} path(s) discovered."
        if hits:
            summary += " " + " | ".join(hits[:4])
        return summary


class WhatWebTool(Tool):
    name = "whatweb"
    description = "Web technology, server, and framework fingerprinting."

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="http")
        a = [t for t in (args or []) if t not in (target, u_target)]
        if not any(x.startswith("--color") for x in a):
            a.append("--color=never")
        if "--no-errors" not in a:
            a.append("--no-errors")
        return ["whatweb"] + a + [u_target]

    def summarize(self, target, stdout):
        lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
        if not lines:
            return f"whatweb fingerprint of {target}: no response."
        return f"whatweb fingerprint: {lines[0][:180]}"


class Wafw00fTool(Tool):
    name = "wafw00f"
    description = "Web Application Firewall (WAF) detection and identification."

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="https")
        a = [t for t in (args or []) if t not in (target, u_target)]
        if "--no-colors" not in a:
            a.append("--no-colors")
        return ["wafw00f"] + a + [u_target]

    def summarize(self, target, stdout):
        for ln in stdout.splitlines():
            s = ln.strip()
            if "is behind" in s or "No WAF detected" in s:
                return f"wafw00f on {target}: {s.lstrip('[+-] ')}"
        return f"wafw00f check completed for {target}."


class SslscanTool(Tool):
    name = "sslscan"
    description = "TLS/SSL certificate, protocol, and cipher-suite security audit."

    def build_command(self, target, args=None):
        host_port = re.sub(r"^https?://", "", target).split("/")[0]
        a = [t for t in (args or []) if t not in (target, host_port)]
        if "--no-colour" not in a and "--no-color" not in a:
            a.append("--no-colour")
        return ["sslscan"] + a + [host_port]

    def summarize(self, target, stdout):
        enabled = [
            ln.strip()
            for ln in stdout.splitlines()
            if any(ln.strip().startswith(p) for p in ("SSLv", "TLSv")) and "enabled" in ln
        ]
        summary = f"sslscan of {target}: {len(enabled)} protocol(s) enabled."
        if enabled:
            summary += " " + ", ".join(p.split()[0] for p in enabled)
        return summary


class TracerouteTool(Tool):
    name = "traceroute"
    description = "Network route and hop latency path analysis."

    def build_command(self, target, args=None):
        host = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0]
        a = [t for t in (args or []) if t not in (target, host)]
        if "-n" not in a:
            a.append("-n")
        if "-m" not in a:
            a.extend(["-m", "15"])
        if "-w" not in a:
            a.extend(["-w", "1"])
        return ["traceroute"] + a + [host]

    def summarize(self, target, stdout):
        hops = [ln for ln in stdout.splitlines() if ln.strip() and ln.strip()[0].isdigit()]
        return f"traceroute to {target}: {len(hops)} hop(s) traced."


class CurlTool(Tool):
    name = "curl"
    description = "HTTP response header, redirect, and security-header inspection."

    _BLOCKED_FLAGS = {"-o", "--output", "-O", "-d", "--data", "--data-raw", "-F", "--form", "-T", "-X", "--request"}

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="https")
        raw = [t for t in (args or []) if t not in (target, u_target)]
        safe_args: list[str] = []
        skip_next = False
        for tok in raw:
            if skip_next:
                skip_next = False
                continue
            if tok in self._BLOCKED_FLAGS:
                skip_next = True
                continue
            safe_args.append(tok)
        if not any(f in safe_args for f in ("-I", "--head")):
            safe_args.insert(0, "-I")
        for flag in ("-sS", "-L"):
            if flag not in safe_args:
                safe_args.append(flag)
        if "--max-time" not in safe_args and "-m" not in safe_args:
            safe_args.extend(["--max-time", "8"])
        return ["curl"] + safe_args + [u_target]

    def summarize(self, target, stdout):
        lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
        status_lines = [ln for ln in lines if ln.upper().startswith("HTTP/")]
        server = next((ln for ln in lines if ln.lower().startswith("server:")), "")
        sec_headers = [
            ln.split(":", 1)[0]
            for ln in lines
            if ln.lower().startswith(("strict-transport-security:", "content-security-policy:", "x-frame-options:", "x-content-type-options:"))
        ]
        parts = []
        if status_lines:
            parts.append(status_lines[-1])
        if server:
            parts.append(server)
        parts.append(f"security headers present: {len(sec_headers)}")
        return f"curl HTTP inspection ({target}): " + " | ".join(parts)