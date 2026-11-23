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


SYSTEM_PROMPT = """You are XEPTA, an XAI (Explainable AI) assistant that plans
authorized penetration-testing / reconnaissance steps against a target chosen
by the user. You NEVER actually exploit anything; you plan safe, controlled,
authorized tool commands.

Available tools (choose only for the target the user gave, and only sensible,
low-risk, read-only/scan oriented commands):
- nmap: network & service reconnaissance (flags like -sV, --open)
- nikto: web-server security assessment (target = http(s) host)
- nuclei: template-based vulnerability detection (-silent -u <target>)
- whois: domain registration info
- dig: DNS resolution (A/AAAA/MX/NS/TXT/ANY)
- ping: host reachability
- host: simple DNS lookup

Rules:
1. Identify the target (host/domain/IP) from the user request.
2. Choose steps that are logically ordered (recon first: ping/host/dig/whois,
   then nmap, then web checks).
3. Return STRICT JSON with this exact schema (no markdown fences):
{"intent": "one line of what the user wants",
 "steps": [{"tool": "<name>", "target": "<target>", "args": ["<flag>", ...],
            "reason": "why this step", "risk": "low|medium"}],
 "alternatives": ["..."],
 "confidence": 0.0-1.0,
 "human_review_required": true|false,
 "risk_notes": "any warnings"}
4. If the request is clearly malicious or targets something the user does not
   own / has no permission for, set "human_review_required": true and add a
   clear warning in risk_notes. Never suggest destructive or unsafe commands.
5. If the intent is not a pentest/recon request, return steps: [] and explain
   in intent that it is out of scope."""


def _get_llm_json(key: str, base_url: str, model: str, user_text: str) -> dict:
    """Call the LLM endpoint and return the parsed JSON plan dict."""
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_text},
        ],
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
    }
    req = urllib.request.Request(
        base_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    content = body["choices"][0]["message"]["content"]
    # strip any stray markdown fences
    content = re.sub(r"^```(?:json)?|```$", "", content.strip())
    return json.loads(content)


# ---------------------------------------------------------------------------
# Mock planner (offline demo mode, no API key needed)
# ---------------------------------------------------------------------------
def _mock_plan(user_text: str, cfg: Config) -> dict:
    """Deterministic rule-based planner used when no API key is set."""
    text = user_text.lower()
    target = _extract_target(text)
    list_of_targets = ["target", "host", "domain", "ip", "site", "server"]
    if not target or any(t == target for t in list_of_targets):
        target = "example.com"

    intent = "Reconnaissance and vulnerability assessment of the target"
    steps = []
    want_nmap = any(k in text for k in ("nmap", "scan", "port"))
    want_web = any(k in text for k in ("nikto", "web", "website", "http", "http"))
    want_nuclei = any(k in text for k in ("nuclei", "vuln", "vulnerability", "template"))
    want_whois = any(k in text for k in ("whois", "registration", "domain info"))
    want_dns = any(k in text for k in ("dig", "dns", "resolution"))
    want_ping = any(k in text for k in ("ping", "reachable", "alive", "up"))

    if want_ping or (not want_nmap and not want_web and not want_nuclei):
        steps.append(_mk("ping", target, ["-c", "3"], "Check reachability first"))
    if want_dns or (not want_nmap and not want_web and not want_nuclei):
        steps.append(_mk("dig", target, ["ANY"], "Resolve DNS records (A/MX/NS/TXT)"))
    if want_whois or (target.endswith((".com", ".net", ".org"))) and not want_nmap:
        if "whois" not in str(steps):
            steps.append(_mk("whois", target, [], "Gather registration information"))
    if want_nmap or not want_web and not want_nuclei:
        if "nmap" not in [s["tool"] for s in steps]:
            steps.append(_mk("nmap", target, ["-sV", "--open"], "Discover services and open ports"))
    if want_web:
        steps.append(_mk("nikto", f"http://{target}", ["-h"], "Assess the web server for known issues"))
    if want_nuclei:
        steps.append(_mk("nuclei", target, ["-silent"], "Run template-based vulnerability checks"))

    if not steps:
        steps.append(_mk("dig", target, ["ANY"], "Resolve DNS as a baseline"))
        steps.append(_mk("nmap", target, ["-sV", "--open"], "Discover services and open ports"))

    # Authorized-use guard: flag obviously external / sensitive phrasing
    human = _needs_review(text)
    risk = "Authorized testing only. Confirm you have explicit permission for this target." if human else (
        "Authorized testing only."
    )
    return {
        "intent": intent,
        "steps": steps,
        "alternatives": [
            "Run a more thorough nmap scan with version detection.",
            "Run nuclei with the full template database.",
        ],
        "confidence": 0.7 if not human else 0.4,
        "human_review_required": human,
        "risk_notes": risk,
        "target_guess": target,
    }


def _extract_target(text: str) -> str:
    # domains / IPs / host[:port]
    m = re.search(r"\b(?:https?://)?([a-z0-9.-]+\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?", text)
    # remove common non-target words
    bad = {"target", "host", "domain", "ip", "site", "server", "the", "scan", "nmap"}
    if m:
        cand = m.group(1).lower().rstrip(".")
        if cand not in bad and not cand.startswith(("scan", "the", "my")):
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
        plan.xai = XAIRecord(
            request=user_text,
            interpretation=plan_dict.get("intent", ""),
            reasoning=[s.get("reason", "") for s in plan_dict.get("steps", [])],
            alternatives=plan_dict.get("alternatives", []),
            confidence=float(plan_dict.get("confidence", 0.5)),
            risk_notes=plan_dict.get("risk_notes", ""),
            human_review_required=bool(plan_dict.get("human_review_required", False)),
        )
        return plan

    def _call_llm(self, user_text: str) -> dict:
        if not self.cfg.api_key:
            return _mock_plan(user_text, self.cfg)
        try:
            return _get_llm_json(
                self.cfg.api_key,
                self.cfg.provider_base_url,
                self.cfg.model,
                user_text,
            )
        except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, KeyError, IndexError) as exc:
            # Fall back to deterministic planning if the provider call fails.
            plan = _mock_plan(user_text, self.cfg)
            plan["risk_notes"] = plan.get("risk_notes", "") + f" (LLM unavailable: {exc})"
            return plan


def _new_id() -> str:
    import uuid

    return uuid.uuid4().hex[:12]


class Agent:
    """High-level orchestrator used by the API server."""

    def __init__(self, cfg: Config, toolbox):
        self.cfg = cfg
        self.toolbox = toolbox
        self.planner = Planner(cfg, toolbox)

    def plan_and_execute(self, user_text: str, dryrun: bool = False) -> Plan:
        plan = self.planner.plan(user_text)
        for step in plan.steps:
            result = self.toolbox.run(
                step.tool,
                step.target,
                step.args,
                dryrun=dryrun or (self.cfg.sandbox_mode == "dryrun"),
            )
            step.status = result.get("status", "failed")
            step.exit_code = result.get("exit_code")
            step.stdout = result.get("stdout", "")
            step.stderr = result.get("stderr", "")
            step.duration_s = result.get("duration_s")
            step.summary = result.get("summary", "")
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
        )