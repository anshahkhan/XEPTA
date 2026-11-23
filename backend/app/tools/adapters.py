"""Concrete security-tool adapters for XEPTA."""

from __future__ import annotations

from .base import Tool


class NmapTool(Tool):
    name = "nmap"
    description = "Network and service reconnaissance / port scanning."

    def build_command(self, target, args=None):
        a = args or ["-sV", "--open"]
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
        a = args or ["-h"]
        # nikto needs the target directly after -h
        return ["nikto"] + a + [target]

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
        a = args or ["-silent"]
        return ["nuclei"] + a + ["-u", target]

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
        # If target is a bare host/domain, default to ANY resolution.
        a = args or []
        record = ""
        for n in a:
            if n in ("A", "AAAA", "MX", "NS", "TXT", "ANY", "SOA", "CNAME"):
                record = n
                break
        if not record:
            record = "ANY"
            a = ["ANY"]
        return ["dig"] + a + [target]

    def summarize(self, target, stdout):
        answers = [ln for ln in stdout.splitlines() if ln.strip().startswith(target)]
        summary = f"dig DNS lookup for {target}: {len(answers)} answer line(s)."
        if answers:
            summary += " " + " ; ".join(a.strip().split()[-1] for a in answers[:3])
        return summary


class PingTool(Tool):
    name = "ping"
    description = "Host reachability check (ICMP)."

    def build_command(self, target, args=None):
        # -c 3 for a bounded count; on Windows flag is -n, but target is Linux
        a = args or ["-c", "3"]
        return ["ping"] + a + [target]

    def summarize(self, target, stdout):
        alive = "1 received" in stdout or "1 packets received" in stdout
        return f"ping {target}: {'reachable (1+ reply)' if alive else 'no reply'}"


class HostTool(Tool):
    name = "host"
    description = "Simple DNS lookup tool."

    def build_command(self, target, args=None):
        return ["host"] + (args or []) + [target]

    def summarize(self, target, stdout):
        lines = [ln for ln in stdout.splitlines() if ln.strip()]
        return f"host lookup for {target}: {len(lines)} record(s)."