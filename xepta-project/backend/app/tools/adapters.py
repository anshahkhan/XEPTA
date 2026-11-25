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


def _sanitize_args(
    raw_args: list[str] | None,
    targets: tuple[str, ...],
    blocked_flags: set[str] | None = None,
    blocked_with_value: set[str] | None = None,
) -> list[str]:
    """Strip target duplicates and disallowed flags (including flag=value forms)."""
    blocked_flags = blocked_flags or set()
    blocked_with_value = blocked_with_value or set()
    cleaned: list[str] = []
    skip_next = False
    for tok in raw_args or []:
        if skip_next:
            skip_next = False
            continue
        flag_name = tok.split("=", 1)[0]
        if flag_name in blocked_with_value:
            if "=" not in tok:
                skip_next = True
            continue
        if flag_name in blocked_flags:
            continue
        if tok in targets:
            continue
        cleaned.append(tok)
    return cleaned


class NmapTool(Tool):
    name = "nmap"
    description = "Network and service reconnaissance / port scanning."

    _BLOCKED_FLAGS = {"-A", "--osscan-guess", "-O"}
    _BLOCKED_WITH_VALUE = {"-oN", "-oX", "-oG", "-oS", "-oA", "-iL", "--datadir", "--resume"}

    def recommended_timeout(self, target, args=None):
        joined = " ".join(str(a) for a in (args or []))
        if "-sn" in joined or "-F" in joined:
            return 180
        if "--top-ports" in joined or "--script" in joined:
            return 480
        return 360

    def build_command(self, target, args=None):
        host = re.sub(r"^https?://", "", target).split("/")[0]
        raw = _sanitize_args(
            args or ["-sV", "--open"],
            (target, host),
            self._BLOCKED_FLAGS,
            self._BLOCKED_WITH_VALUE,
        )
        a: list[str] = []
        for tok in raw:
            if tok == "-sS":
                # WSL non-root runs TCP connect scan reliably without raw socket CAP_NET_RAW
                a.append("-sT")
            elif tok == "-p-":
                a.extend(["--top-ports", "1000"])
            else:
                a.append(tok)
        if not a:
            a = ["-sV", "--open"]
        if not any(t in a for t in ("-T1", "-T2", "-T3", "-T4", "-T5")):
            a = ["-T4"] + a
        return ["nmap"] + a + [host]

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

    _BLOCKED_WITH_VALUE = {"-o", "-output", "-Format", "-Save"}

    def recommended_timeout(self, target, args=None):
        raw = [str(a) for a in (args or [])]
        for idx, tok in enumerate(raw):
            if tok in ("-maxtime", "-m") and idx + 1 < len(raw):
                val = raw[idx + 1].rstrip("sSmM")
                if val.isdigit():
                    secs = int(val) * (60 if raw[idx + 1].lower().endswith("m") else 1)
                    return max(120, min(600, secs + 60))
        return 300

    def clean_stderr(self, stderr: str, stdout: str) -> str:
        # Nikto prints an informational "+ ERROR: Host maximum execution time..." on stderr when -maxtime ends cleanly
        lines = [
            ln
            for ln in stderr.splitlines()
            if "Host maximum execution time" not in ln
        ]
        return "\n".join(lines).strip()

    def build_command(self, target, args=None):
        clean_target = target.replace("http://", "").replace("https://", "").strip("/")
        a = _strip_flag_with_value(list(args or []), "-h", (target, clean_target))
        a = _sanitize_args(a, (target, clean_target), set(), self._BLOCKED_WITH_VALUE)

        cmd = ["nikto", "-h", clean_target] + a
        if target.startswith("https://") and "-ssl" not in cmd:
            cmd.append("-ssl")
        if not any(k in cmd for k in ("-maxtime", "-m")):
            cmd.extend(["-maxtime", "180s"])
        if not any(k in cmd for k in ("-Tuning", "-T")):
            cmd.extend(["-Tuning", "1,2,b", "-timeout", "10"])
        elif "-timeout" not in cmd:
            cmd.extend(["-timeout", "10"])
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

    _BLOCKED_FLAGS = {"-headless", "-hl", "-update-templates", "-ut"}
    _BLOCKED_WITH_VALUE = {"-o", "-output", "-l", "-list", "-me", "-markdown-export"}

    def recommended_timeout(self, target, args=None):
        joined = " ".join(str(a) for a in (args or [])).lower()
        if "cves" in joined or "cve" in joined:
            return 480
        if "-tags" in joined or "-as" in joined or "-automatic-scan" in joined:
            return 360
        return 300

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="https")
        raw = _strip_flag_with_value(list(args or ["-as"]), "-u", (target, u_target))
        a = _sanitize_args(raw, (target, u_target), self._BLOCKED_FLAGS, self._BLOCKED_WITH_VALUE)

        if "-silent" not in a:
            a.append("-silent")
        if "-nc" not in a and "-no-color" not in a:
            a.append("-nc")
        if "-duc" not in a:
            a.append("-duc")
        if not any(k in a for k in ("-tags", "-t", "-w", "-workflows", "-as", "-automatic-scan")):
            a.extend(["-as"])
        if "-timeout" not in a:
            a.extend(["-timeout", "10"])
        if "-retries" not in a:
            a.extend(["-retries", "1"])
        if "-mhe" not in a and "-max-host-error" not in a:
            a.extend(["-mhe", "10"])
        if "-rate-limit" not in a:
            a.extend(["-rate-limit", "100"])
        return ["nuclei"] + a + ["-u", u_target]

    def summarize(self, target, stdout):
        findings = [ln.strip() for ln in stdout.splitlines() if ln.strip() and "[" in ln]
        cves = sorted({m.upper() for ln in findings for m in re.findall(r"CVE-\d{4}-\d{4,7}", ln, re.I)})
        summary = f"nuclei scan of {target}: {len(findings)} template match(es)"
        if cves:
            summary += f" (CVEs: {', '.join(cves[:6])})"
        elif findings:
            summary += f" ({'; '.join(findings[:3])})"
        return summary + "."


class WhoisTool(Tool):
    name = "whois"
    description = "Domain and registration information gathering."

    def recommended_timeout(self, target, args=None):
        return 120

    def build_command(self, target, args=None):
        host = re.sub(r"^https?://", "", target).split("/")[0]
        a = _sanitize_args(args, (target, host))
        return ["whois"] + a + [host]

    def summarize(self, target, stdout):
        lines = stdout.splitlines()
        keys = [
            "Registrar:",
            "Creation Date:",
            "Registrant Name:",
            "Name Server:",
            "OrgName:",
            "NetRange:",
            "CIDR:",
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

    def recommended_timeout(self, target, args=None):
        return 90

    def build_command(self, target, args=None):
        host = re.sub(r"^https?://", "", target).split("/")[0]
        raw_args = _sanitize_args(args, (target, host), {"+trace"}, set())
        record_types = {"A", "AAAA", "MX", "NS", "TXT", "ANY", "SOA", "CNAME", "PTR", "CAA"}
        records = [t.upper() for t in raw_args if t.upper() in record_types]
        flags = [t for t in raw_args if t.upper() not in record_types]
        if not any(f.startswith("+time") for f in flags):
            flags.extend(["+time=6", "+tries=2"])

        if "-x" in flags:
            flags_no_x = [f for f in flags if f != "-x"]
            return ["dig"] + flags_no_x + ["-x", host]

        if not records or (len(records) == 1 and records[0] == "ANY"):
            records = ["A", "MX", "NS", "TXT"]

        queries: list[str] = []
        for rec in records:
            if rec == "ANY":
                continue
            queries.extend([host, rec])
        if not queries:
            queries = [host, "A"]
        return ["dig"] + flags + queries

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
        if not answers:
            # Handle +short output where there are no ;; ANSWER SECTION headers
            answers = [ln.strip() for ln in stdout.splitlines() if ln.strip() and not ln.strip().startswith(";")]
        summary = f"dig DNS lookup for {target}: {len(answers)} answer line(s)."
        if answers:
            summary += " " + " ; ".join(a.split()[-1] for a in answers[:4])
        return summary


class PingTool(Tool):
    name = "ping"
    description = "Host reachability check (ICMP)."

    def recommended_timeout(self, target, args=None):
        return 90

    _BLOCKED_FLAGS = {"-f", "-A"}
    _BLOCKED_WITH_VALUE = {"-l"}

    def build_command(self, target, args=None):
        host = re.sub(r"^https?://", "", target).split("/")[0]
        a = _sanitize_args(args, (target, host), self._BLOCKED_FLAGS, self._BLOCKED_WITH_VALUE)
        # Always enforce bounded -c count between 1 and 10
        if "-c" in a:
            idx = a.index("-c")
            if idx + 1 < len(a):
                try:
                    cnt = max(1, min(10, int(a[idx + 1])))
                    a[idx + 1] = str(cnt)
                except ValueError:
                    a[idx + 1] = "3"
            else:
                a.append("3")
        else:
            a = ["-c", "3"] + a
        return ["ping"] + a + [host]

    def summarize(self, target, stdout):
        if "0 received" in stdout or "100% packet loss" in stdout:
            return f"ping {target}: no reply (host unreachable or dropping ICMP)."
        if "bytes from" in stdout or "received" in stdout:
            return f"ping {target}: host is reachable and responding to ICMP."
        return f"ping {target}: check completed."


class HostTool(Tool):
    name = "host"
    description = "Simple DNS lookup tool."

    def recommended_timeout(self, target, args=None):
        return 90

    def build_command(self, target, args=None):
        host = re.sub(r"^https?://", "", target).split("/")[0]
        a = _sanitize_args(args, (target, host))
        return ["host"] + a + [host]

    def summarize(self, target, stdout):
        lines = [ln for ln in stdout.splitlines() if ln.strip()]
        return f"host lookup for {target}: {len(lines)} record(s)."


class GobusterTool(Tool):
    name = "gobuster"
    description = "Web directory and DNS subdomain enumeration."

    _DEFAULT_DIR_WORDLIST = "/usr/share/wordlists/xepta-common.txt"
    _DEFAULT_DNS_WORDLIST = "/usr/share/wordlists/xepta-subdomains.txt"
    _BLOCKED_WITH_VALUE = {"-o", "--output", "-w", "--wordlist"}

    def recommended_timeout(self, target, args=None):
        joined = " ".join(str(a) for a in (args or []))
        if "-x" in joined:
            return 300
        return 240

    def build_command(self, target, args=None):
        raw_args = list(args or [])
        mode = "dir"
        if raw_args and raw_args[0] in ("dir", "dns"):
            mode = raw_args[0]
            raw_args = raw_args[1:]

        if mode == "dns":
            domain = re.sub(r"^https?://", "", target).split("/")[0]
            a = _strip_flag_with_value(raw_args, "-d", (target, domain))
            a = _strip_flag_with_value(a, "--do", (target, domain))
            a = _strip_flag_with_value(a, "--domain", (target, domain))
            a = _sanitize_args(a, (target, domain), set(), self._BLOCKED_WITH_VALUE)
            for flag in ("-q", "--no-progress", "--no-color"):
                if flag not in a:
                    a.append(flag)
            if "-t" not in a and "--threads" not in a:
                a.extend(["-t", "10"])
            return ["gobuster", "dns", "--domain", domain, "-w", self._DEFAULT_DNS_WORDLIST] + a

        u_target = _ensure_http_url(target, default_scheme="http")
        a = _strip_flag_with_value(raw_args, "-u", (target, u_target))
        a = _strip_flag_with_value(a, "--url", (target, u_target))
        a = _sanitize_args(a, (target, u_target), set(), self._BLOCKED_WITH_VALUE)
        for flag in ("-q", "--no-progress", "--no-color"):
            if flag not in a:
                a.append(flag)
        if "-t" not in a and "--threads" not in a:
            a.extend(["-t", "15"])
        if "--timeout" not in a:
            a.extend(["--timeout", "10s"])
        return ["gobuster", "dir", "-u", u_target, "-w", self._DEFAULT_DIR_WORDLIST] + a

    def summarize(self, target, stdout):
        hits = [ln.strip() for ln in stdout.splitlines() if "(Status:" in ln or ln.strip().startswith("Found:")]
        summary = f"gobuster scan of {target}: {len(hits)} item(s) discovered."
        if hits:
            summary += " " + " | ".join(hits[:4])
        return summary


class WhatWebTool(Tool):
    name = "whatweb"
    description = "Web technology, server, and framework fingerprinting."

    def recommended_timeout(self, target, args=None):
        return 150

    _BLOCKED_WITH_VALUE = {"--log-brief", "--log-verbose", "--log-xml", "--log-json", "--log-sql"}

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="http")
        a = _sanitize_args(args, (target, u_target), set(), self._BLOCKED_WITH_VALUE)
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

    def recommended_timeout(self, target, args=None):
        return 120

    _BLOCKED_WITH_VALUE = {"-o", "--output"}

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="https")
        a = _sanitize_args(args, (target, u_target), set(), self._BLOCKED_WITH_VALUE)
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

    def recommended_timeout(self, target, args=None):
        return 180

    def _is_success(self, exit_code, stdout, stderr=""):
        combined = f"{stdout}\n{stderr}".lower()
        if "could not open a connection" in combined or "connection refused" in combined:
            return False
        return exit_code == 0

    _BLOCKED_WITH_VALUE = {"--xml"}

    def build_command(self, target, args=None):
        host_port = re.sub(r"^https?://", "", target).split("/")[0]
        a = _sanitize_args(args, (target, host_port), set(), self._BLOCKED_WITH_VALUE)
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

    def recommended_timeout(self, target, args=None):
        return 90

    _BLOCKED_FLAGS = {"-I", "-T", "--icmp", "--tcp"}

    def build_command(self, target, args=None):
        host = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0]
        a = _sanitize_args(args, (target, host), self._BLOCKED_FLAGS)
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
    description = "HTTP response header, redirect, and read-only endpoint inspection."

    def recommended_timeout(self, target, args=None):
        return 90

    _BLOCKED_FLAGS = {"-O", "--remote-name"}
    _BLOCKED_WITH_VALUE = {
        "-o", "--output", "-d", "--data", "--data-raw", "--data-binary",
        "-F", "--form", "-T", "--upload-file", "-X", "--request",
    }

    def build_command(self, target, args=None):
        u_target = _ensure_http_url(target, default_scheme="https")
        safe_args = _sanitize_args(args, (target, u_target), set(), self._BLOCKED_WITH_VALUE)
        safe_args = [tok for tok in safe_args if tok not in self._BLOCKED_FLAGS]

        # Ensure minimum 45s --max-time so slow Cloudflare/WAF/origin redirects never time out prematurely
        normalized: list[str] = []
        has_max_time = False
        skip_next = False
        for idx, tok in enumerate(safe_args):
            if skip_next:
                skip_next = False
                continue
            if tok in ("--max-time", "-m"):
                has_max_time = True
                if idx + 1 < len(safe_args):
                    try:
                        val = max(45, int(float(safe_args[idx + 1])))
                    except ValueError:
                        val = 45
                    normalized.extend(["--max-time", str(val)])
                    skip_next = True
                else:
                    normalized.extend(["--max-time", "45"])
            elif tok.startswith("--max-time="):
                has_max_time = True
                try:
                    val = max(45, int(float(tok.split("=", 1)[1])))
                except ValueError:
                    val = 45
                normalized.append(f"--max-time={val}")
            else:
                normalized.append(tok)
        safe_args = normalized

        # Prefer IPv4 in WSL unless -6 explicitly requested to avoid unreachable IPv6 stalls
        if "-4" not in safe_args and "-6" not in safe_args and "--ipv4" not in safe_args and "--ipv6" not in safe_args:
            safe_args.insert(0, "-4")

        # If target points to a specific read-only endpoint like robots.txt, security.txt, wp-json, allow GET unless -I requested
        has_specific_path = any(
            p in u_target.lower() for p in ("/robots.txt", "/security.txt", "/.well-known/", "/wp-json", "/sitemap")
        )
        if not has_specific_path and not any(f in safe_args for f in ("-I", "--head", "-i", "--include")):
            safe_args.insert(0, "-I")
        for flag in ("-sS", "-L"):
            if flag not in safe_args:
                safe_args.append(flag)
        if not has_max_time:
            safe_args.extend(["--max-time", "45"])
        if "--max-filesize" not in safe_args:
            safe_args.extend(["--max-filesize", "262144"])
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
        if sec_headers:
            parts.append(f"security headers present: {len(sec_headers)}")
        elif not status_lines and lines:
            parts.append(f"{len(lines)} body line(s) fetched")
        else:
            parts.append("security headers present: 0")
        return f"curl HTTP inspection ({target}): " + " | ".join(parts)