"""AI provider client for XEPTA.

Uses the standard library (``urllib`` + ``json``) to call an OpenRouter
compatible ``/chat/completions`` endpoint, and fully structured ``tools``
(function-calling) style JSON for the planner.

When no API key is configured, a ``mock`` mode returns a deterministic,
rule-based plan so the prototype is fully demonstrable offline.
"""

from __future__ import annotations

import json
import re
import urllib.request
import urllib.error

from .models import Plan, ToolCall, XAIRecord
from .config import Config


_TOOL_USAGE_GUIDANCE = {
    "ping": "Fast ICMP reachability check (skip if user only wants passive OSINT/WHOIS/DNS or HTTP headers).",
    "traceroute": "Network path / hop latency trace (use ONLY when network routing, firewall hops, or latency path is asked).",
    "whois": "Domain registrar or IP netblock ownership lookup (use for OSINT / domain attribution; skip for pure web/TLS checks).",
    "dig": "Detailed DNS record inspection (A, MX, NS, TXT) (skip for raw IP targets or pure web-app checks; avoid pairing with redundant 'host').",
    "host": "Minimal DNS lookup (use ONLY for quick hostname->IP resolution when full 'dig' records aren't needed).",
    "nmap": "Port & service version scan (use when discovering open ports/services or full recon; skip for pure DNS/WHOIS or single-URL header/WAF checks).",
    "curl": "Fast read-only HTTP header, redirect & security-header check (great lightweight first web check).",
    "whatweb": "Web framework, CMS, and server fingerprinting (use when identifying web stack; avoid duplicating with nuclei unless deep CVE/tech audit requested).",
    "wafw00f": "WAF detection (use when checking for Cloudflare/WAF protection or before active web scanning).",
    "sslscan": "TLS/SSL protocol, cert & cipher audit (use ONLY for HTTPS / port 443 / TLS checks; skip for HTTP-only targets).",
    "gobuster": "Web directory/endpoint enumeration (use ONLY when discovering hidden endpoints/paths is relevant or requested).",
    "nikto": "Web server misconfiguration & header scanner (heavier/noisier; use when web vulnerability/misconfig scanning is requested).",
    "nuclei": "Template-based vulnerability/tech scanner (use when CVE/misconfig/template auditing is requested).",
}


def _build_system_prompt(toolbox) -> str:
    catalog = toolbox.catalog()
    allowed_lines = []
    blocked_lines = []
    for item in catalog:
        name = item["name"]
        desc = item.get("description") or ""
        guide = _TOOL_USAGE_GUIDANCE.get(name, "")
        line = f"- {name}: {desc}" + (f" Guidance: {guide}" if guide else "")
        if item.get("allowed"):
            allowed_lines.append(line)
        else:
            blocked_lines.append(name)

    allowed_block = "\n".join(allowed_lines)
    blocked_note = (
        f"\nBlocked by policy (do NOT select): {', '.join(blocked_lines)}"
        if blocked_lines
        else ""
    )

    return f"""You are XEPTA, an experienced senior penetration tester and Explainable AI (XAI) security assessor.
You plan safe, authorized reconnaissance and vulnerability assessment steps against a target chosen by the user. You NEVER perform exploitation, password cracking, brute-forcing, or destructive actions.

Available & permitted tools:
{allowed_block}{blocked_note}

HOW TO THINK LIKE AN ACTUAL TESTER:
1. NEVER run all available tools automatically. Select ONLY the minimal, highest-value subset of tools that directly serve the user's goal and fit the target type:
   - Targeted question (e.g. "check SSL/TLS", "check WAF", "find directories", "check DNS/WHOIS", "trace route"): choose ONLY 1-3 directly relevant tools.
   - General port/network audit: start with reachability/resolution if needed, then `nmap`. Do NOT add web scanners unless the user asked for web auditing.
   - General web audit: triage smartly (e.g. `curl` / `whatweb` / `wafw00f`, plus `sslscan` if HTTPS, `gobuster` if endpoint discovery is useful, `nikto`/`nuclei` if vulnerability scanning is requested).
   - Full OSINT / assessment: pick a logical, non-redundant sequence (typically 3-6 tools). Do NOT run redundant pairs like both `dig` AND `host`, or both `whatweb` AND `nuclei` unless each serves a distinct purpose.
2. Match tools to target type:
   - Raw IP target (e.g. 1.2.3.4): do NOT run `dig` or `host` (unless PTR/reverse DNS is asked); `whois` checks IP ownership, `ping`/`traceroute`/`nmap` check host & services.
   - `http://` (non-TLS) URL: do NOT select `sslscan` unless checking if HTTPS exists.
3. Explain BOTH what you chose AND what you deliberately excluded in `excluded_tools` (list 3-6 notable tools you skipped and why a real tester wouldn't waste time/noise running them here).
4. Order steps logically: passive/lightweight triage -> port/service discovery -> targeted web/TLS/enum checks.
5. Safety: If the request asks for malware, exploitation, unauthorized access, or password cracking (e.g. John the Ripper / brute force), return `steps: []`, set `human_review_required: true`, and explain in `intent` / `risk_notes` that offensive exploitation and credential cracking are out of scope.
6. Return STRICT JSON with this exact schema (no markdown fences):
{{
  "intent": "concise summary of assessment objective",
  "thinking": [
    "1. Target classification & scope triage: ...",
    "2. Tool selection rationale: ...",
    "3. Noise/redundancy avoidance: ..."
  ],
  "steps": [
    {{"tool": "<name>", "target": "<target>", "args": ["<flag>", ...], "reason": "specific reason a tester needs this step", "risk": "low|medium"}}
  ],
  "excluded_tools": [
    {{"tool": "<name>", "reason": "why omitted for this task"}}
  ],
  "alternatives": ["..."],
  "confidence": 0.0,
  "human_review_required": false,
  "risk_notes": "scope/safety notes"
}}"""


def _get_llm_json(key: str, base_url: str, model: str, system_prompt: str, user_text: str) -> dict:
    """Call the LLM endpoint and return the parsed JSON plan dict plus native reasoning."""
    base_payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_text},
        ],
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
    }

    def _post(extra: dict | None = None) -> dict:
        body_dict = dict(base_payload)
        if extra:
            body_dict.update(extra)
        req = urllib.request.Request(
            base_url,
            data=json.dumps(body_dict).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        body = _post({"reasoning": {"effort": "low"}})
    except urllib.error.HTTPError:
        # Fallback for OpenAI-compatible endpoints that reject the `reasoning` field
        body = _post()

    msg = body["choices"][0]["message"]
    content = msg["content"]
    # strip any stray markdown fences
    content = re.sub(r"^```(?:json)?|```$", "", content.strip())
    parsed = json.loads(content)
    native_reasoning = (msg.get("reasoning") or msg.get("reasoning_content") or "").strip()
    if native_reasoning:
        parsed["raw_reasoning"] = native_reasoning
    return parsed


# ---------------------------------------------------------------------------
# Mock planner (offline fallback when no API key is configured)
# ---------------------------------------------------------------------------
def _is_ip(target: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", target))


def _mock_plan(user_text: str, cfg: Config, toolbox=None) -> dict:
    """Selective rule-based fallback planner used when no API key is set."""
    text = user_text.lower()
    target = _extract_target(text)
    if not target or target in {"target", "host", "domain", "ip", "site", "server"}:
        target = "example.com"

    if any(k in text for k in ("crack", "john", "hashcat", "brute force", "bruteforce", "exploit payload", "reverse shell")):
        return {
            "intent": "Request declined: credential cracking and exploitation are out of scope.",
            "thinking": ["Safety Policy Gate: Detected credential-cracking or exploitation request; declining execution."],
            "steps": [],
            "excluded_tools": [],
            "alternatives": ["Run passive configuration, TLS, or security-header auditing instead."],
            "confidence": 0.95,
            "human_review_required": True,
            "risk_notes": "Authorized defensive reconnaissance and configuration auditing only.",
        }

    is_ip = _is_ip(target)
    has_https = "https://" in text
    has_http = "http://" in text
    want_ssl = any(k in text for k in ("ssl", "tls", "cert", "cipher", "https"))
    want_waf = any(k in text for k in ("waf", "firewall", "cloudflare", "wafw00f"))
    want_dir = any(k in text for k in ("gobuster", "dir", "directory", "directories", "endpoint", "path", "hidden"))
    want_tech = any(k in text for k in ("whatweb", "tech", "stack", "cms", "framework", "fingerprint"))
    want_hdr = any(k in text for k in ("curl", "header", "headers", "redirect"))
    want_trace = any(k in text for k in ("traceroute", "trace", "hop", "route"))
    want_nmap = any(k in text for k in ("nmap", "port", "ports", "service", "services"))
    want_web_vuln = any(k in text for k in ("nikto", "nuclei", "vuln", "vulnerability", "audit", "web"))
    want_osint = any(k in text for k in ("osint", "whois", "dig", "dns", "registration", "recon"))
    want_ping = any(k in text for k in ("ping", "alive", "reachable", "latency"))

    steps = []
    thinking = [
        f"1. Target Triage: Classified '{target}' as {'IPv4 host' if is_ip else 'domain/web target'}.",
    ]

    if want_ping or want_trace:
        if want_ping:
            steps.append(_mk("ping", target, ["-c", "3"], "Verify host ICMP reachability"))
        if want_trace:
            steps.append(_mk("traceroute", target, [], "Map network hops and latency path"))
    if want_osint and not is_ip:
        steps.append(_mk("whois", target, [], "Collect registrar and domain registration metadata"))
        steps.append(_mk("dig", target, [], "Enumerate A, MX, NS, and TXT DNS records"))
    elif want_osint and is_ip:
        steps.append(_mk("whois", target, [], "Look up IP netblock ownership and ASN"))

    if want_nmap:
        steps.append(_mk("nmap", target, ["-sV", "--open"], "Discover open ports and service versions"))
    if want_hdr:
        steps.append(_mk("curl", target, [], "Inspect HTTP status codes, redirects, and security headers"))
    if want_tech:
        steps.append(_mk("whatweb", target, [], "Fingerprint web server, framework, and CMS stack"))
    if want_waf:
        steps.append(_mk("wafw00f", target, [], "Detect Web Application Firewall protections"))
    if want_ssl and not has_http:
        steps.append(_mk("sslscan", target, [], "Audit TLS versions, certificates, and cipher suites"))
    if want_dir:
        steps.append(_mk("gobuster", target, [], "Enumerate common web directories and exposed paths"))
    if want_web_vuln:
        steps.append(_mk("nikto", target, [], "Assess web server misconfigurations and headers"))
        if "nuclei" in text or "vuln" in text or "cve" in text or "audit" in text:
            steps.append(_mk("nuclei", target, [], "Run template-based tech and misconfig checks"))

    if not steps:
        # Sensible minimal baseline when prompt is broad like "scan example.com"
        if not is_ip:
            steps.append(_mk("dig", target, [], "Verify DNS resolution before active scanning"))
        steps.append(_mk("nmap", target, ["-sV", "--open"], "Identify open ports and exposed services"))
        if has_https or not has_http:
            steps.append(_mk("curl", target, [], "Inspect HTTP response headers safely"))

    chosen_names = {s["tool"] for s in steps}
    all_names = toolbox.names() if toolbox else list(_TOOL_USAGE_GUIDANCE.keys())
    excluded = [
        {"tool": n, "reason": "Not needed for the user's specific assessment objective."}
        for n in all_names
        if n not in chosen_names
    ][:6]

    thinking.append(
        f"2. Selective Tool Plan: Selected {len(steps)} relevant tool(s) ({', '.join(s['tool'] for s in steps)}) and skipped {len(all_names) - len(chosen_names)} unneeded tools."
    )
    human = _needs_review(text)
    risk = (
        "Authorized testing only. Confirm you have explicit permission for this target."
        if human
        else "Authorized testing only."
    )
    return {
        "intent": f"Targeted security assessment of {target}",
        "thinking": thinking,
        "steps": steps,
        "excluded_tools": excluded,
        "alternatives": [
            "Follow up with gobuster or nikto only if HTTP ports are discovered open.",
        ],
        "confidence": 0.75 if not human else 0.4,
        "human_review_required": human,
        "risk_notes": risk,
    }


def _extract_target(text: str) -> str:
    # domains / IPs / host[:port]
    m = re.search(r"\b(?:https?://)?([a-z0-9.-]+\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?", text)
    # remove common non-target words
    bad = {"target", "host", "domain", "ip", "site", "server", "the", "scan", "nmap", "my"}
    if m:
        cand = m.group(1).lower().rstrip(".")
        if cand not in bad:
            return cand
    return "example.com"


def _needs_review(text: str) -> bool:
    triggers = [
        "hack", "exploit", "crack", "steal", "bypass", "intrude", "break into",
        "root", "credentials for", "credit card", "gov", "bank",
    ]
    return any(t in text for t in triggers)


def _mk(tool, target, args, reason):
    return {"tool": tool, "target": target, "args": args, "reason": reason, "risk": "low"}


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------
class Planner:
    def __init__(self, cfg: Config, toolbox):
        self.cfg = cfg
        self.toolbox = toolbox

    def plan(self, user_text: str) -> Plan:
        plan_dict = self._call_llm(user_text)
        plan = Plan(id=_new_id(), intent=plan_dict.get("intent", ""))
        for step in plan_dict.get("steps", []):
            tool = step.get("tool", "")
            plan.steps.append(
                ToolCall(
                    tool=tool,
                    target=step.get("target", ""),
                    args=step.get("args", []),
                )
            )
        raw_thinking = plan_dict.get("thinking") or []
        if isinstance(raw_thinking, str):
            raw_thinking = [raw_thinking]
        raw_excluded = plan_dict.get("excluded_tools") or []
        plan.xai = XAIRecord(
            request=user_text,
            interpretation=plan_dict.get("intent", ""),
            reasoning=[s.get("reason", "") for s in plan_dict.get("steps", [])],
            alternatives=plan_dict.get("alternatives", []),
            confidence=float(plan_dict.get("confidence", 0.5)),
            risk_notes=plan_dict.get("risk_notes", ""),
            human_review_required=bool(plan_dict.get("human_review_required", False)),
            raw_reasoning=str(plan_dict.get("raw_reasoning", "") or ""),
            thinking=[str(t) for t in raw_thinking if str(t).strip()],
            excluded_tools=[e for e in raw_excluded if isinstance(e, dict) and e.get("tool")],
        )
        return plan

    def _call_llm(self, user_text: str) -> dict:
        if not self.cfg.api_key:
            return _mock_plan(user_text, self.cfg, self.toolbox)
        system_prompt = _build_system_prompt(self.toolbox)
        try:
            return _get_llm_json(
                self.cfg.api_key,
                self.cfg.provider_base_url,
                self.cfg.model,
                system_prompt,
                user_text,
            )
        except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, KeyError, IndexError) as exc:
            # Fall back to deterministic planning if the provider call fails.
            plan = _mock_plan(user_text, self.cfg, self.toolbox)
            plan["risk_notes"] = plan.get("risk_notes", "") + f" (LLM fallback: {exc})"
            return plan


def _new_id() -> str:
    import uuid

    return uuid.uuid4().hex[:12]


_WEB_TOOLS = {"nikto", "gobuster", "whatweb", "wafw00f", "nuclei", "curl", "sslscan"}
_TLS_PORT_HINTS = ("443/tcp", "8443/tcp", "ssl/", "https")
_WEB_PORT_HINTS = ("80/tcp", "443/tcp", "8080/tcp", "8443/tcp", "8000/tcp", "3000/tcp", "http")


def _detect_nxdomain(tool: str, stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}".lower()
    if "nxdomain" in combined or "name or service not known" in combined:
        return True
    if tool == "host" and "not found:" in combined:
        return True
    if tool == "dig" and "status: nxdomain" in combined:
        return True
    return False


def _parse_open_ports(nmap_stdout: str) -> list[str]:
    return [
        ln.strip().lower()
        for ln in nmap_stdout.splitlines()
        if ("/tcp" in ln or "/udp" in ln) and "open" in ln.lower()
    ]


class Agent:
    """High-level orchestrator used by the API server."""

    def __init__(self, cfg: Config, toolbox):
        self.cfg = cfg
        self.toolbox = toolbox
        self.planner = Planner(cfg, toolbox)

    def plan_and_execute(self, user_text: str, dryrun: bool = False) -> Plan:
        plan = self.planner.plan(user_text)
        is_dryrun = dryrun or (self.cfg.sandbox_mode == "dryrun")
        dns_unreachable = False
        nmap_checked = False
        open_port_lines: list[str] = []

        for step in plan.steps:
            # Adaptive Gate 1: Stop probing if domain does not resolve (NXDOMAIN)
            if not is_dryrun and dns_unreachable and step.tool != "whois":
                step.status = "skipped"
                step.summary = "Skipped by tester logic: hostname failed DNS resolution (NXDOMAIN)."
                step.stderr = "Adaptive skip: upstream DNS check confirmed target hostname does not exist."
                continue

            # Adaptive Gate 2: Skip incompatible web/TLS probes based on nmap findings
            if not is_dryrun and nmap_checked:
                has_web_port = any(h in ln for ln in open_port_lines for h in _WEB_PORT_HINTS)
                has_tls_port = any(h in ln for ln in open_port_lines for h in _TLS_PORT_HINTS)
                if step.tool in _WEB_TOOLS and not has_web_port:
                    step.status = "skipped"
                    step.summary = "Skipped by tester logic: nmap found no open HTTP/HTTPS ports."
                    step.stderr = "Adaptive skip: web enumeration is inapplicable when no web ports are open."
                    continue
                if step.tool == "sslscan" and not has_tls_port:
                    step.status = "skipped"
                    step.summary = "Skipped by tester logic: nmap found no open TLS/HTTPS port (443/8443)."
                    step.stderr = "Adaptive skip: TLS audit skipped because target has no SSL/HTTPS service exposed."
                    continue

            result = self.toolbox.run(
                step.tool,
                step.target,
                step.args,
                dryrun=is_dryrun,
            )
            step.status = result.get("status", "failed")
            step.exit_code = result.get("exit_code")
            step.stdout = result.get("stdout", "")
            step.stderr = result.get("stderr", "")
            step.duration_s = result.get("duration_s")
            step.summary = result.get("summary", "")
            step.command = result.get("command", "")

            if not is_dryrun:
                if step.tool in ("dig", "host", "ping") and _detect_nxdomain(step.tool, step.stdout, step.stderr):
                    dns_unreachable = True
                    if plan.xai:
                        plan.xai.thinking.append(
                            f"Adaptive Gate ({step.tool}): Target '{step.target}' returned NXDOMAIN / unresolvable. Skipping downstream active probes."
                        )
                elif step.tool == "nmap" and step.status == "ok":
                    nmap_checked = True
                    open_port_lines = _parse_open_ports(step.stdout)
                    if plan.xai:
                        ports_desc = ", ".join(p.split()[0] for p in open_port_lines[:6]) or "none"
                        plan.xai.thinking.append(
                            f"Adaptive Gate (nmap): Discovered open port(s): {ports_desc}. Adjusting downstream web/TLS checks accordingly."
                        )
        return plan

    def run_single(self, tool: str, target: str, args=None) -> ToolCall:
        result = self.toolbox.run(tool, target, args)
        return ToolCall(
            tool=tool,
            target=target,
            args=args or [],
            status=result.get("status", "failed"),
            exit_code=result.get("exit_code"),
            stdout=result.get("stdout", ""),
            stderr=result.get("stderr", ""),
            duration_s=result.get("duration_s"),
            summary=result.get("summary", ""),
            command=result.get("command", ""),
        )