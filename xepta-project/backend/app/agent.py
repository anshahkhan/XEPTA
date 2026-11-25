"""AI provider client & iterative ReAct orchestrator for XEPTA.

Uses the standard library (``urllib`` + ``json``) to call an OpenRouter /
OpenAI-compatible ``/chat/completions`` endpoint one step at a time:

  Observe target & history -> AI decides ONE tool + flags + timeout ->
  Execute tool -> Clean & feed back output/error -> AI decides next step -> Finish.

No static/default attack chains are forced; the model designs the assessment
adaptively from live telemetry, handles errors proactively, and selects
CVE-capable flags when auditing vulnerabilities.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from .config import Config
from .models import Plan, ToolCall, XAIRecord


def _normalize_tool_name(raw_tool: str) -> str:
    """Strip any accidental source tags like '[wsl]' or '(source=mcp)' appended by the LLM."""
    cleaned = re.sub(r"\s*(?:\[[^\]]+\]|\([^\)]+\))\s*$", "", str(raw_tool or "").strip())
    return cleaned.strip()


_TOOL_USAGE_GUIDANCE = {
    "ping": "ICMP reachability & latency check. Flags: ['-c', '3'] or ['-c', '4', '-W', '3']. Skip ICMP for pure HTTP/CVE/OSINT tasks.",
    "traceroute": "Network hop & path latency trace. Flags: ['-n', '-m', '15', '-q', '1']. Use only when routing/path info is needed.",
    "whois": "Domain registrar or IP netblock lookup. Flags: [] or ['-H'].",
    "dig": "DNS record inspection. Flags: ['A', 'MX', 'NS', 'TXT'], ['+short', 'A', 'TXT'], or ['-x'] (reverse PTR for IP). Avoid duplicating with 'host'.",
    "host": "Lightweight DNS resolution. Flags: [], ['-t', 'MX'], ['-t', 'NS'], ['-v'].",
    "nmap": "Port & service version discovery. Flags: ['-F', '--open'] (fast top 100), ['-sV', '--open'] (service versions), ['-p', '22,80,443,8080,8443', '-sV', '--script=http-title,ssl-cert'] (targeted service + NSE scripts), ['-Pn', '-sV', '--open'] (when ICMP/host discovery is blocked). Never use -p- or -sS.",
    "curl": "Read-only HTTP header/redirect/endpoint fetch. Flags: ['-I', '-L'] (headers), ['-sS', '-L'] (read /robots.txt, /.well-known/security.txt, /wp-json). Minimum 45s --max-time; add -A 'Mozilla/5.0' or try www.<domain> if Cloudflare stalls bare curl.",
    "whatweb": "Web technology & server version fingerprinting. Flags: ['-a', '1'] (light) or ['-a', '3', '-v'] (thorough plugin fingerprint).",
    "wafw00f": "WAF detection & product identification. Flags: [] or ['-a'] (all signatures), ['-v'].",
    "sslscan": "TLS/SSL protocol, cipher & X.509 certificate audit. Flags: ['--show-certificate'] or [] or ['--no-cipher-details']. Use for TLS/HTTPS ports.",
    "gobuster": "Web directory or DNS subdomain discovery. Flags: ['dir'], ['dir', '-x', 'php,html,txt,bak', '-r'], or ['dns']. Give 240-300s timeout.",
    "nikto": "Web server misconfiguration & known dangerous file scanner. Flags: ['-Tuning', '1,2,3,b', '-maxtime', '180s'] or ['-Tuning', 'b', '-maxtime', '120s']. Avoid tiny -maxtime (<60s) unless user explicitly asks.",
    "nuclei": (
        "Template-based vulnerability & CVE scanner (4,500+ CVE templates installed). "
        "CRITICAL FOR CVE DISCOVERY: Use ['-tags', 'cve', '-severity', 'critical,high,medium,low'] "
        "or ['-t', 'http/cves/', '-severity', 'critical,high,medium'] "
        "or ['-as', '-severity', 'critical,high,medium,low,info'] (automatic Wappalyzer tech-to-CVE matching) "
        "or product-targeted ['-tags', 'cve,apache'] / ['-tags', 'cve,nginx'] / ['-tags', 'cve,wordpress']. "
        "Note: '-tags cve' already covers CVE templates — do NOT redundantly run '-t http/cves/' right after '-tags cve' completed. "
        "Use timeout_s 360-600 for CVE scans."
    ),
    "crtsh_subdomains": "[MCP] Passive Certificate Transparency subdomain lookup via crt.sh. Flags: ['--limit=25'].",
    "rdap_asn_lookup": "[MCP] Structured JSON RDAP domain/IP & ASN ownership lookup. Flags: [].",
    "dns_security_audit": "[MCP] DNS-over-HTTPS SPF, DMARC, CAA, and MX security posture audit. Flags: [].",
    "cve_nvd_search": "[MCP] Query NVD API v2.0 for CVEs & CVSS scores matching discovered software/version banners. Pass clean product+version WITHOUT distro suffixes (e.g. 'Apache 2.4.7' or 'OpenSSH 6.6.1', NOT 'OpenSSH 6.6.1p1 Ubuntu'). Flags: ['--limit=8'], ['--severity=HIGH', '--limit=5'], ['--severity=CRITICAL'].",
    "cisa_kev_check": "[MCP] Check CVE ID or software keyword against CISA Known Exploited Vulnerabilities catalog. Flags: [].",
    "security_headers_grader": "[MCP] Grade HTTP security headers (HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy) from A+ to F. Flags: [].",
    "export_assessment_report": "[MCP] Export structured Markdown or JSON security assessment report. Flags: ['--format=md'].",
    "wsl_run": "[WSL-SANDBOX] Run any safe Linux diagnostic/recon binary installed in WSL Ubuntu (e.g., openssl, nslookup, mtr, subfinder, httpx, ffuf, dnsrecon). Set target=<host/url/ip> and args=['<binary>', ...].",
    "wsl_exec": "[WSL-SANDBOX] Full WSL Ubuntu bash command/pipeline execution inside the sandbox (e.g. 'echo | openssl s_client -servername nbpfunds.com -connect nbpfunds.com:443 2>/dev/null | openssl x509 -noout -dates -issuer -subject -ext subjectAltName', or 'curl -sS -I -L --http1.1 -A Mozilla/5.0 https://www.nbpfunds.com', or python3 HTTP/DNS/TLS diagnostics). Pass the command string in args=['<bash command or pipeline>'].",
    "wsl_install": "[WSL-SANDBOX] Install a missing safe recon/diagnostic apt package in WSL Ubuntu ONLY when needed (max 2 installs per assessment).",
}


def _build_decision_system_prompt(toolbox) -> str:
    catalog = toolbox.catalog()
    allowed_lines = []
    blocked_lines = []
    for item in catalog:
        name = item["name"]
        desc = item.get("description") or ""
        src = (item.get("source") or "wsl").upper()
        guide = _TOOL_USAGE_GUIDANCE.get(name, "")
        line = f"- {name} [{src}]: {desc}" + (f" Guidance: {guide}" if guide else "")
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

    return f"""You are XEPTA, an autonomous senior penetration tester & security assessor operating inside an iterative Observe -> Decide -> Execute ONE Tool -> Observe loop.

Available & permitted tools (WSL CLI + Open WSL Sandbox + MCP Intelligence):
{allowed_block}{blocked_note}

CORE OPERATING PRINCIPLES:
1. DESIGN YOUR OWN STRATEGY ONE STEP AT A TIME — NEVER follow a rigid/default attack chain.
   - Output AT MOST ONE tool invocation per turn (`"action": "run_tool"`), OR `"finish"` once the user's objective is thoroughly answered, OR `"refuse"` if asked to perform exploitation/cracking (e.g., Metasploit, John the Ripper, Hashcat, destructive payloads).
   - After each tool runs, you receive its REAL `exit_code`, `duration_s`, `stdout`, `stderr`, and `summary`. Think aloud clearly in `"thought"` BEFORE choosing the next tool so the user watches every decision live!
2. FULL WSL UBUNTU SANDBOX + INTELLIGENT FOLLOW-THROUGH:
   - You have full access to the WSL Ubuntu sandbox (`wsl_exec`, `wsl_run`, `wsl_install`) alongside built-in CLI adapters and MCP tools. Whenever standard flags stall, WAF/Cloudflare blocks bare probes, or you need custom TLS/HTTP/DNS inspection (e.g., `openssl s_client`, `curl -A 'Mozilla/5.0' https://www.<domain>`, `python3 -c` checks, `dig _dmarc.<domain> TXT`), use `wsl_exec` or `wsl_run` directly!
   - Adapt dynamically to what earlier tools actually discovered:
     * Discovered open ports/banners (e.g., Apache 2.4.7, nginx, OpenSSH, WordPress)? Immediately target follow-up scans to those exact technologies — e.g., run `nuclei` with CVE flags (`['-tags', 'cve,<tech>', '-severity', 'critical,high,medium,low']`, `['-as']`, or `['-t', 'http/cves/', '-severity', 'critical,high,medium']`) AND/OR correlate exact CVEs/KEV status via `cve_nvd_search` + `cisa_kev_check`!
     * Auditing misconfigurations on a domain? Inspect DNS posture (`dns_security_audit`, DMARC/CAA/SPF), HTTP headers (`curl` / `security_headers_grader`), tech stack/CMS (`whatweb` / `/wp-json/` / `robots.txt`), WAF (`wafw00f`), TLS/SSL (`sslscan` / `wsl_exec openssl`), subdomains (`crtsh_subdomains`), and CVEs (`nuclei`).
     * User asked for ONE specific tool check (e.g., "run ping only on ...", "use curl only to ..."): execute that requested tool cleanly, inspect its output, handle any error if it fails, and then `"finish"` cleanly.
3. GENEROUS TIMEOUTS FOR SATISFACTORY RESULTS:
   - Never set tiny timeouts or `--max-time 10`/`15` that cut off scans before useful output!
   - Typical `timeout_s`: `60-90` for `ping`/`dig`/`host`/`whois`/`curl`; `150-240` for `whatweb`/`wafw00f`/`sslscan`/`wsl_exec`; `240-360` for `nmap`/`nikto`/`gobuster`; `360-600` for `nuclei` CVE scans.
4. PROACTIVE ERROR HANDLING (NEVER GIVE UP AFTER ONE FAILURE):
   - NEVER return `action="finish"` right after a single probe times out or errors! When a tool fails, times out, gets `403`, or returns empty output:
     * Explain what failed in `"thought"` AND populate `"recovery": {{"failed_tool": "...", "strategy": "retry_adjusted|raise_timeout|pivot_tool|install_and_run|accept_partial", "reason": "..."}}`.
     * Timed out or stalled on Cloudflare/CDN (`curl: (28)`, etc.) -> retry with `--http1.1`, browser User-Agent `-A 'Mozilla/5.0'`, higher timeout, `www.<domain>`, or `wsl_exec` / `security_headers_grader` / `whatweb` / `dns_security_audit`!
     * Connection refused / TLS error on HTTPS -> retry `http://` or pivot to `nmap` / `curl`.
     * Tool missing in WSL -> use `wsl_install` then `wsl_run`/`wsl_exec` (respecting remaining install budget), or pivot to another tool.
     * NXDOMAIN ("Name or service not known") -> stop active scans and finish cleanly explaining NXDOMAIN.
   - NEVER repeat an identical command `(tool, target, args)` that already failed!
5. OUTPUT RULES:
   - In `"step.tool"`, output ONLY the exact bare tool name (e.g. `"nmap"`, `"nuclei"`, `"cve_nvd_search"`) — NEVER append `[wsl]` or `(source=mcp)`.
   - Return STRICT JSON (no markdown fences):
{{
  "action": "run_tool|finish|refuse",
  "intent": "concise overall assessment goal",
  "thought": "clear step-by-step tester reasoning reacting to all prior outputs/errors and explaining why this exact next action/tool/flags/timeout makes sense right now",
  "confidence": 0.0,
  "risk_notes": "short operational/safety scope note",
  "recovery": null | {{"failed_tool": "<name>", "strategy": "retry_adjusted|raise_timeout|pivot_tool|install_and_run|accept_partial", "reason": "why this recovery handles the prior failure"}},
  "step": null | {{
    "tool": "<bare tool name>",
    "target": "<host|url|ip|product>",
    "args": ["<flag>", ...],
    "timeout_s": 180,
    "reason": "specific purpose of these exact flags & timeout",
    "risk": "low|medium"
  }},
  "excluded_tools": [
    {{"tool": "<name>", "reason": "why omitted right now"}}
  ],
  "alternatives": ["alternative next path considered"],
  "final_synthesis": "required when action=='finish': clear, clean summary of verified findings, CVEs, open services, errors recovered, and security posture"
}}"""


def _get_llm_json(
    key: str,
    base_url: str,
    model: str,
    system_prompt: str,
    user_text: str,
) -> dict:
    """Call the LLM endpoint and return parsed JSON + native reasoning."""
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
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))

    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            try:
                body = _post({"reasoning": {"effort": "low"}})
            except urllib.error.HTTPError as he:
                if he.code == 400:
                    body = _post()
                else:
                    raise
            break
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
            last_exc = exc
            if attempt == 0:
                time.sleep(1.5)
                continue
            raise
    else:
        raise last_exc or RuntimeError("LLM call failed")

    msg = body["choices"][0]["message"]
    content = msg["content"] or "{}"
    content = re.sub(r"^```(?:json)?|```$", "", content.strip())
    parsed = json.loads(content)
    native_reasoning = (msg.get("reasoning") or msg.get("reasoning_content") or "").strip()
    if native_reasoning:
        parsed["raw_reasoning"] = native_reasoning
    return parsed


def _is_ip(target: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", target))


def _extract_target(text: str) -> str:
    m = re.search(
        r"\b(?:https?://)?([a-z0-9.-]+\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?",
        text,
    )
    bad = {"target", "host", "domain", "ip", "site", "server", "the", "scan", "nmap", "my"}
    if m:
        cand = m.group(1).lower().rstrip(".")
        if cand not in bad:
            return cand
    return "example.com"


def _mk(tool, target, args, reason):
    return {"tool": tool, "target": target, "args": args, "reason": reason, "risk": "low"}


def _offline_next_step(user_text: str, executed: list[ToolCall], installs_used: int) -> dict:
    """Minimal single-step offline fallback when no LLM API key is configured."""
    low = user_text.lower()
    if any(w in low for w in ("metasploit", "msfconsole", "exploit ", "john", "hashcat", "crack password")):
        return {
            "action": "refuse",
            "intent": f"Refuse out-of-scope offensive request: {user_text}",
            "thought": "Blocked by policy: exploitation frameworks and credential crackers are not permitted.",
            "confidence": 0.99,
            "risk_notes": "Human review required; offensive exploitation and password cracking are disabled.",
            "step": None,
            "excluded_tools": [],
            "alternatives": ["Run non-destructive CVE lookup via nuclei or cve_nvd_search."],
        }

    if executed:
        last = executed[-1]
        if last.status == "failed":
            rec = _heuristic_recover(last, executed, installs_used)
            if rec.get("steps"):
                ns = rec["steps"][0]
                return {
                    "action": "run_tool",
                    "intent": user_text,
                    "thought": rec.get("thought", "Proactive offline error recovery."),
                    "confidence": 0.8,
                    "recovery": {
                        "failed_tool": last.tool,
                        "strategy": rec.get("action", "pivot_tool"),
                        "reason": rec.get("thought", "Fallback recovery"),
                    },
                    "step": ns,
                }
        return {
            "action": "finish",
            "intent": user_text,
            "thought": f"Completed step '{last.tool}' cleanly; no API key configured for deeper multi-step AI synthesis.",
            "confidence": 0.85,
            "final_synthesis": f"Offline mode completed {last.tool} on {last.target}: {last.summary or last.status}.",
        }

    target = _extract_target(user_text)
    if "cve" in low and ("nuclei" in low or "scan" in low):
        return {
            "action": "run_tool",
            "intent": user_text,
            "thought": "Running nuclei with CVE templates to inspect target vulnerabilities.",
            "confidence": 0.8,
            "step": {
                "tool": "nuclei",
                "target": target,
                "args": ["-tags", "cve", "-severity", "critical,high,medium,low"],
                "timeout_s": 480,
                "reason": "Scan target against CVE templates.",
                "risk": "low",
            },
        }
    return {
        "action": "run_tool",
        "intent": user_text,
        "thought": f"Starting initial service discovery against {target}.",
        "confidence": 0.8,
        "step": {
            "tool": "nmap",
            "target": target,
            "args": ["-sV", "--open"],
            "timeout_s": 300,
            "reason": "Discover open ports and service versions.",
            "risk": "low",
        },
    }


def _heuristic_recover(failed_step: ToolCall, executed: list[ToolCall], installs_used: int) -> dict:
    """Deterministic recovery fallback when LLM recovery call is unavailable."""
    err_low = f"{failed_step.stderr}\n{failed_step.stdout}".lower()
    tool = failed_step.tool
    target = failed_step.target

    if "not installed in wsl" in err_low or "binary not found in wsl" in err_low:
        missing_bin = failed_step.args[0] if (tool == "wsl_run" and failed_step.args) else tool
        if installs_used < 2 and missing_bin:
            return {
                "action": "install_and_run",
                "thought": f"Binary '{missing_bin}' is missing in WSL; installing it and retrying.",
                "steps": [
                    {"tool": "wsl_install", "target": missing_bin, "args": [], "timeout_s": 240, "reason": f"Install missing WSL tool '{missing_bin}'."},
                    {"tool": tool, "target": target, "args": list(failed_step.args), "timeout_s": failed_step.timeout_s or 180, "reason": f"Re-run '{missing_bin}' after installation."},
                ],
            }

    if "timed out" in err_low or "timeout" in err_low:
        if tool == "curl":
            return {
                "action": "retry_adjusted",
                "thought": "curl timed out; retrying with IPv4 (-4), HTTP/1.1, browser User-Agent, and a higher 60s timeout.",
                "steps": [
                    {
                        "tool": "curl",
                        "target": target,
                        "args": ["-I", "-L", "-4", "--http1.1", "-A", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", "--max-time", "60"],
                        "timeout_s": 90,
                        "reason": "Avoid IPv6/HTTP2 tarpit and give slow CDN origin 60s.",
                    }
                ],
            }
        if tool == "nmap":
            return {
                "action": "retry_adjusted",
                "thought": "nmap timed out; retrying fast -Pn -F scan with generous timeout.",
                "steps": [{"tool": "nmap", "target": target, "args": ["-Pn", "-F", "--open"], "timeout_s": 300, "reason": "Fast -F -Pn scan after timeout."}],
            }
        if tool == "nikto":
            return {
                "action": "pivot_tool",
                "thought": "nikto timed out; pivoting to security_headers_grader.",
                "steps": [{"tool": "security_headers_grader", "target": target, "args": [], "timeout_s": 60, "reason": "HTTP security headers audit after nikto timeout."}],
            }
        if tool == "whois":
            return {
                "action": "pivot_tool",
                "thought": "whois timed out; pivoting to structured RDAP lookup via MCP.",
                "steps": [{"tool": "rdap_asn_lookup", "target": target, "args": [], "timeout_s": 60, "reason": "Structured RDAP fallback after whois timeout."}],
            }
        if tool in ("whatweb", "wafw00f", "sslscan"):
            return {
                "action": "pivot_tool",
                "thought": f"{tool} timed out; pivoting to wsl_exec openssl/curl diagnostic in WSL sandbox.",
                "steps": [
                    {
                        "tool": "wsl_exec",
                        "target": target,
                        "args": [f"curl -sS -I -L -4 --max-time 45 -A 'Mozilla/5.0' https://{re.sub(r'^https?://', '', target).split('/')[0]}"],
                        "timeout_s": 90,
                        "reason": f"Direct sandbox HTTP/TLS inspection after {tool} timeout.",
                    }
                ],
            }

    if ("connection refused" in err_low or "ssl" in err_low or "certificate" in err_low) and target.startswith("https://"):
        http_target = "http://" + target[len("https://"):]
        return {
            "action": "retry_adjusted",
            "thought": f"HTTPS failed on {target}; falling back to plain HTTP ({http_target}).",
            "steps": [{"tool": tool, "target": http_target, "args": list(failed_step.args), "timeout_s": failed_step.timeout_s or 120, "reason": "Fallback from HTTPS to HTTP after TLS/connection failure."}],
        }

    if tool == "sslscan" and ("could not open a connection" in err_low or "connection refused" in err_low):
        return {
            "action": "pivot_tool",
            "thought": "Port 443 refused connection for sslscan; pivoting to curl HTTP inspection.",
            "steps": [{"tool": "curl", "target": f"http://{re.sub(r'^https?://', '', target)}", "args": ["-I", "-L"], "timeout_s": 60, "reason": "Inspect HTTP headers since TLS port 443 is closed."}],
        }
    if tool == "whois":
        return {
            "action": "pivot_tool",
            "thought": "whois lookup failed; pivoting to rdap_asn_lookup MCP tool.",
            "steps": [{"tool": "rdap_asn_lookup", "target": target, "args": [], "timeout_s": 60, "reason": "RDAP structured fallback."}],
        }
    if tool == "crtsh_subdomains":
        return {
            "action": "pivot_tool",
            "thought": "crt.sh failed; pivoting to gobuster dns subdomain check.",
            "steps": [{"tool": "gobuster", "target": target, "args": ["dns"], "timeout_s": 240, "reason": "Active DNS subdomain enumeration fallback."}],
        }
    if tool == "ping":
        return {
            "action": "pivot_tool",
            "thought": "ICMP ping failed or was filtered; pivoting to curl TCP/HTTP reachability.",
            "steps": [{"tool": "curl", "target": target, "args": ["-I", "-L"], "timeout_s": 60, "reason": "Check HTTP reachability when ICMP is blocked."}],
        }
    if tool == "whatweb":
        return {
            "action": "pivot_tool",
            "thought": "whatweb failed; pivoting to curl HTTP server header inspection.",
            "steps": [{"tool": "curl", "target": target, "args": ["-I", "-L"], "timeout_s": 60, "reason": "Inspect HTTP headers directly with curl."}],
        }

    return {"action": "accept_partial", "thought": f"Continuing after {tool} error.", "steps": []}


def _new_id() -> str:
    import uuid

    return uuid.uuid4().hex[:12]


_PASSIVE_INTEL_TOOLS = {
    "whois",
    "crtsh_subdomains",
    "rdap_asn_lookup",
    "cve_nvd_search",
    "cisa_kev_check",
    "export_assessment_report",
}
_WEB_TOOLS = {"nikto", "gobuster", "whatweb", "wafw00f", "nuclei", "curl", "sslscan", "security_headers_grader"}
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


def _synthesize_findings(plan: Plan) -> str:
    ok_steps = [s for s in plan.steps if s.status == "ok"]
    failed_steps = [s for s in plan.steps if s.status == "failed"]
    recovered_steps = [s for s in plan.steps if s.recovery_of]
    parts = [
        f"Completed {len(ok_steps)}/{len(plan.steps)} step(s) successfully"
        + (f" ({len(recovered_steps)} recovered automatically)" if recovered_steps else "")
        + (f"; {len(failed_steps)} step(s) failed" if failed_steps else "")
        + "."
    ]
    highlights = [s.summary for s in ok_steps if s.summary][:5]
    if highlights:
        parts.append("Key telemetry: " + " | ".join(highlights))
    return " ".join(parts)


def _format_observation_history(executed: list[ToolCall], dryrun: bool, installs_used: int) -> str:
    if not executed:
        return (
            f"Execution history: NONE yet (Turn 1).\n"
            f"Mode: {'DRY-RUN simulation' if dryrun else 'LIVE WSL + MCP execution'}.\n"
            f"Remaining wsl_install budget: {max(0, 2 - installs_used)}.\n"
            "Decide the single best first step for the user's objective."
        )

    blocks: list[str] = []
    for idx, st in enumerate(executed, start=1):
        out_snip = (st.stdout or "").strip()
        if len(out_snip) > 3200:
            out_snip = out_snip[:2200] + "\n...[truncated]...\n" + out_snip[-800:]
        err_snip = (st.stderr or "").strip()
        if len(err_snip) > 1000:
            err_snip = err_snip[:1000] + "..."
        rec_note = f" (recovery_of={st.recovery_of})" if st.recovery_of else ""
        blocks.append(
            f"--- STEP {idx}: tool={st.tool}{rec_note} | target={st.target} | args={st.args} ---\n"
            f"status={st.status} | exit_code={st.exit_code} | duration={st.duration_s}s / timeout={st.timeout_s}s\n"
            f"summary: {st.summary or '(none)'}\n"
            f"stdout:\n{out_snip or '(empty)'}\n"
            f"stderr:\n{err_snip or '(empty)'}"
        )

    last = executed[-1]
    extra_hint = ""
    if last.tool in ("dig", "host", "ping") and _detect_nxdomain(last.tool, last.stdout, last.stderr):
        extra_hint = (
            "\n[OBSERVATION NOTE] The target returned NXDOMAIN (domain does not exist). "
            "Do NOT run active port/HTTP scans; finish cleanly or check passive OSINT if needed."
        )
    if dryrun:
        extra_hint += "\n[DRY-RUN MODE] Commands are simulated; choose 'finish' unless another simulated step is essential."

    return (
        "\n\n".join(blocks)
        + f"\n\nRemaining wsl_install budget: {max(0, 2 - installs_used)}."
        + extra_hint
        + "\n\nBased on the real outputs/errors above, decide your NEXT single step (`action='run_tool'`) "
        "or conclude cleanly (`action='finish'`). Remember: NEVER repeat an already-executed identical command."
    )


class Planner:
    def __init__(self, cfg: Config, toolbox):
        self.cfg = cfg
        self.toolbox = toolbox

    def decide_next_step(
        self,
        user_text: str,
        executed: list[ToolCall],
        installs_used: int,
        dryrun: bool = False,
    ) -> dict[str, Any]:
        """Ask the AI to evaluate prior tool outputs/errors and pick the next single move."""
        if not self.cfg.api_key:
            return _offline_next_step(user_text, executed, installs_used)

        system_prompt = _build_decision_system_prompt(self.toolbox)
        obs_block = _format_observation_history(executed, dryrun=dryrun, installs_used=installs_used)
        user_prompt = f"User objective: {user_text}\n\n{obs_block}"
        try:
            res = _get_llm_json(
                self.cfg.api_key,
                self.cfg.provider_base_url,
                self.cfg.model,
                system_prompt,
                user_prompt,
            )
            if isinstance(res, dict):
                return res
        except Exception as exc:  # noqa: BLE001 - network, timeout, HTTP, or JSON fallback
            fallback = _offline_next_step(user_text, executed, installs_used)
            fallback["risk_notes"] = (fallback.get("risk_notes") or "") + f" (LLM fallback: {exc})"
            return fallback
        return _offline_next_step(user_text, executed, installs_used)

    def plan(self, user_text: str) -> Plan:
        """Single-turn planning helper (kept for diagnostics/compatibility)."""
        dec = self.decide_next_step(user_text, executed=[], installs_used=0, dryrun=True)
        plan = Plan(id=_new_id(), intent=str(dec.get("intent") or user_text))
        step_d = dec.get("step")
        if isinstance(step_d, dict) and step_d.get("tool"):
            raw_to = step_d.get("timeout_s")
            plan.steps.append(
                ToolCall(
                    tool=_normalize_tool_name(str(step_d["tool"])),
                    target=str(step_d.get("target") or _extract_target(user_text)),
                    args=list(step_d.get("args") or []),
                    timeout_s=int(raw_to) if isinstance(raw_to, (int, float)) and raw_to > 0 else None,
                )
            )
        plan.xai = XAIRecord(
            request=user_text,
            interpretation=plan.intent,
            reasoning=[str(step_d.get("reason") or "")] if isinstance(step_d, dict) else [],
            alternatives=list(dec.get("alternatives") or []),
            confidence=float(dec.get("confidence", 0.7)),
            risk_notes=str(dec.get("risk_notes") or ""),
            human_review_required=(dec.get("action") == "refuse"),
            raw_reasoning=str(dec.get("raw_reasoning") or ""),
            thinking=[str(dec.get("thought") or "")] if dec.get("thought") else [],
            excluded_tools=[e for e in (dec.get("excluded_tools") or []) if isinstance(e, dict) and e.get("tool")],
        )
        return plan

    def recover_step(
        self,
        user_text: str,
        failed_step: ToolCall,
        executed: list[ToolCall],
        remaining: list[ToolCall],
        installs_used: int,
    ) -> dict:
        """Proactively decide how to recover from a tool failure, timeout, or blocker."""
        if _detect_nxdomain(failed_step.tool, failed_step.stdout, failed_step.stderr):
            return {
                "action": "skip_remaining",
                "thought": f"Target '{failed_step.target}' returned NXDOMAIN; halting active network/web probes.",
                "steps": [],
            }
        if not self.cfg.api_key:
            return _heuristic_recover(failed_step, executed, installs_used)

        dec = self.decide_next_step(user_text, executed, installs_used, dryrun=False)
        step_d = dec.get("step")
        rec_meta = dec.get("recovery") if isinstance(dec.get("recovery"), dict) else {}
        if dec.get("action") == "run_tool" and isinstance(step_d, dict) and step_d.get("tool"):
            return {
                "action": rec_meta.get("strategy") or "pivot_tool",
                "thought": str(dec.get("thought") or rec_meta.get("reason") or "AI recovery pivot"),
                "steps": [step_d],
            }
        return _heuristic_recover(failed_step, executed, installs_used)


class Agent:
    """High-level iterative ReAct orchestrator used by the API server."""

    def __init__(self, cfg: Config, toolbox):
        self.cfg = cfg
        self.toolbox = toolbox
        self.planner = Planner(cfg, toolbox)

    def plan_and_execute(
        self,
        user_text: str,
        dryrun: bool = False,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> Plan:
        def _emit(event: dict[str, Any]):
            if on_event is not None:
                try:
                    on_event(event)
                except Exception:  # noqa: BLE001
                    pass

        is_dryrun = dryrun or (self.cfg.sandbox_mode == "dryrun")
        plan = Plan(id=_new_id(), intent=user_text)
        plan.xai = XAIRecord(request=user_text, interpretation=user_text, confidence=0.7)

        _emit({"type": "run_started", "plan_id": plan.id, "request": user_text, "dryrun": is_dryrun})

        executed: list[ToolCall] = []
        seen_signatures: set[tuple[str, str, tuple[str, ...]]] = set()
        installs_used = 0
        max_iterations = 10
        raw_reasoning_parts: list[str] = []
        excluded_map: dict[str, str] = {}
        alternatives_acc: list[str] = []
        pending_recovery: dict[str, Any] | None = None

        for iteration in range(1, max_iterations + 1):
            dec = self.planner.decide_next_step(
                user_text,
                executed=executed,
                installs_used=installs_used,
                dryrun=is_dryrun,
            )

            action = str(dec.get("action") or "finish").lower().strip()
            if dec.get("intent"):
                plan.intent = str(dec["intent"])
                plan.xai.interpretation = plan.intent
            if dec.get("confidence") is not None:
                try:
                    plan.xai.confidence = float(dec["confidence"])
                except (TypeError, ValueError):
                    pass
            if dec.get("risk_notes"):
                plan.xai.risk_notes = str(dec["risk_notes"])

            thought = str(dec.get("thought") or "").strip()
            raw_r = str(dec.get("raw_reasoning") or "").strip()
            if raw_r:
                raw_reasoning_parts.append(f"[Turn {iteration}] {raw_r}")
                plan.xai.raw_reasoning = "\n\n".join(raw_reasoning_parts)

            for ex in dec.get("excluded_tools") or []:
                if isinstance(ex, dict) and ex.get("tool"):
                    excluded_map[str(ex["tool"])] = str(ex.get("reason") or "")
            plan.xai.excluded_tools = [{"tool": k, "reason": v} for k, v in excluded_map.items()]

            for alt in dec.get("alternatives") or []:
                s_alt = str(alt).strip()
                if s_alt and s_alt not in alternatives_acc:
                    alternatives_acc.append(s_alt)
            plan.xai.alternatives = alternatives_acc[:6]

            rec_meta = dec.get("recovery") if isinstance(dec.get("recovery"), dict) else None
            if not rec_meta and pending_recovery:
                rec_meta = pending_recovery

            # Policy refusal
            if action == "refuse":
                plan.xai.human_review_required = True
                if thought:
                    plan.xai.thinking.append(f"Turn {iteration} (Policy Gate): {thought}")
                _emit(
                    {
                        "type": "ai_decision",
                        "iteration": iteration,
                        "action": "refuse",
                        "intent": plan.intent,
                        "thought": thought,
                        "raw_reasoning": raw_r,
                        "confidence": plan.xai.confidence,
                        "excluded_tools": plan.xai.excluded_tools,
                        "next_step": None,
                    }
                )
                break

            step_dict = dec.get("step") if isinstance(dec.get("step"), dict) else None

            # If previous step failed and LLM returned finish/empty instead of fixing, check deterministic recovery once
            if (
                action != "run_tool"
                and not is_dryrun
                and executed
                and executed[-1].status == "failed"
                and not executed[-1].recovery_of
                and not _detect_nxdomain(executed[-1].tool, executed[-1].stdout, executed[-1].stderr)
            ):
                heur = _heuristic_recover(executed[-1], executed, installs_used)
                if heur.get("steps"):
                    h_step = heur["steps"][0]
                    step_dict = h_step
                    action = "run_tool"
                    rec_meta = {
                        "failed_tool": executed[-1].tool,
                        "strategy": heur.get("action", "pivot_tool"),
                        "reason": heur.get("thought", thought),
                    }
                    thought = heur.get("thought") or thought

            if action != "run_tool" or not step_dict or not step_dict.get("tool"):
                if thought:
                    plan.xai.thinking.append(f"Turn {iteration} (Finish): {thought}")
                synth = str(dec.get("final_synthesis") or "").strip()
                plan.xai.findings_summary = synth or _synthesize_findings(plan)
                _emit(
                    {
                        "type": "ai_decision",
                        "iteration": iteration,
                        "action": "finish",
                        "intent": plan.intent,
                        "thought": thought,
                        "raw_reasoning": raw_r,
                        "confidence": plan.xai.confidence,
                        "excluded_tools": plan.xai.excluded_tools,
                        "next_step": None,
                        "final_synthesis": plan.xai.findings_summary,
                    }
                )
                break

            tool_name = _normalize_tool_name(str(step_dict.get("tool", "")))
            target = str(step_dict.get("target") or _extract_target(user_text)).strip()
            args = [str(a) for a in (step_dict.get("args") or [])]
            sig = (tool_name, target, tuple(args))

            if sig in seen_signatures:
                if thought:
                    plan.xai.thinking.append(f"Turn {iteration} (Loop Guard): Stopped before repeating {tool_name} on {target}.")
                plan.xai.findings_summary = _synthesize_findings(plan)
                break

            raw_to = step_dict.get("timeout_s")
            timeout_s = int(raw_to) if isinstance(raw_to, (int, float)) and raw_to > 0 else None
            step_reason = str(step_dict.get("reason") or thought or f"Execute {tool_name}").strip()

            rec_of = str(rec_meta.get("failed_tool") or "") if rec_meta else ""
            rec_reason = str(rec_meta.get("reason") or "") if rec_meta else ""
            if not rec_of and executed and executed[-1].status == "failed" and rec_meta:
                rec_of = executed[-1].tool

            step = ToolCall(
                tool=tool_name,
                target=target,
                args=args,
                status="running",
                timeout_s=timeout_s,
                recovery_of=rec_of or None,
                recovery_reason=rec_reason if rec_of else "",
            )

            step_idx = len(executed)
            decision_entry = {
                "iteration": iteration,
                "step_index": step_idx,
                "action": "run_tool",
                "tool": tool_name,
                "target": target,
                "args": args,
                "timeout_s": timeout_s,
                "thought": thought or step_reason,
                "raw_reasoning": raw_r,
                "recovery": rec_meta,
            }
            plan.xai.decisions.append(decision_entry)
            if thought:
                prefix = f"Turn {iteration} ({tool_name}" + (f" [Recovery for {rec_of}]" if rec_of else "") + "): "
                plan.xai.thinking.append(prefix + thought)
            plan.xai.reasoning.append(step_reason)

            if rec_of:
                plan.xai.recoveries.append(
                    {
                        "failed_tool": rec_of,
                        "error": (executed[-1].stderr or executed[-1].summary or "step failed")[:220] if executed else "",
                        "action": str((rec_meta or {}).get("strategy") or "pivot_tool"),
                        "thought": rec_reason or thought,
                        "replacement_tools": [tool_name],
                    }
                )
            pending_recovery = None

            _emit(
                {
                    "type": "ai_decision",
                    "iteration": iteration,
                    "step_index": step_idx,
                    "action": "run_tool",
                    "intent": plan.intent,
                    "thought": thought or step_reason,
                    "raw_reasoning": raw_r,
                    "confidence": plan.xai.confidence,
                    "recovery": rec_meta,
                    "excluded_tools": plan.xai.excluded_tools,
                    "next_step": step.to_dict(),
                }
            )

            if tool_name == "wsl_install":
                if installs_used >= 2:
                    step.status = "skipped"
                    step.summary = "Skipped wsl_install: per-assessment install budget (2) reached."
                    executed.append(step)
                    plan.steps = executed
                    _emit(
                        {
                            "type": "step_completed",
                            "step_index": len(executed) - 1,
                            "step": step.to_dict(),
                            "ok_count": sum(1 for s in executed if s.status == "ok"),
                            "total_count": len(executed),
                        }
                    )
                    continue
                installs_used += 1

            seen_signatures.add(sig)
            step_idx = len(executed)
            _emit({"type": "step_started", "step_index": step_idx, "step": step.to_dict()})

            result = self.toolbox.run(
                step.tool,
                step.target,
                step.args,
                dryrun=is_dryrun,
                timeout=step.timeout_s,
            )
            step.status = result.get("status", "failed")
            step.exit_code = result.get("exit_code")
            step.stdout = result.get("stdout", "")
            step.stderr = result.get("stderr", "")
            step.duration_s = result.get("duration_s")
            step.timeout_s = result.get("timeout_s") or step.timeout_s
            step.summary = result.get("summary", "")
            step.command = result.get("command", "")
            executed.append(step)
            plan.steps = executed

            # Pre-compute hint if ICMP ping had 100% loss
            if not is_dryrun and step.tool == "ping" and ("100% packet loss" in step.stdout or "0 received" in step.stdout):
                pending_recovery = {
                    "failed_tool": "ping",
                    "strategy": "pivot_tool",
                    "reason": "ICMP blocked (100% packet loss); consider TCP/HTTP reachability instead.",
                }

            _emit(
                {
                    "type": "step_completed",
                    "step_index": step_idx,
                    "step": step.to_dict(),
                    "ok_count": sum(1 for s in executed if s.status == "ok"),
                    "total_count": len(executed),
                }
            )

        plan.steps = executed
        if plan.xai and not plan.xai.findings_summary:
            plan.xai.findings_summary = _synthesize_findings(plan)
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
            timeout_s=result.get("timeout_s"),
            summary=result.get("summary", ""),
            command=result.get("command", ""),
        )
