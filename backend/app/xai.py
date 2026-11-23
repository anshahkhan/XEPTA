"""Explainable AI (XAI) helpers for XEPTA.

Adds human-readable justifications for a plan and per-step reasoning, so the
user can see *why* each command was chosen and what to review before running.
"""

from __future__ import annotations

from .models import Plan, XAIRecord

_RISK_LABEL = {"low": "Low risk", "medium": "Medium risk", "high": "High risk"}


def enrich_plan(plan: Plan, tools_catalog: list[dict]) -> Plan:
    """Attach extra reasoning text to a plan built from the agent."""
    if not plan.xai:
        plan.xai = XAIRecord(request="", interpretation=plan.intent)
    tool_by_name = {t["name"]: t for t in tools_catalog}
    steps_reason = []
    for step in plan.steps:
        meta = tool_by_name.get(step.tool)
        desc = meta["description"] if meta else "security tool"
        allowed = meta["allowed"] if meta else False
        steps_reason.append(
            {
                "tool": step.tool,
                "target": step.target,
                "what_it_does": desc,
                "why": f"Chosen to {desc.lower()} against {step.target}.",
                "allowed": allowed,
                "allow_note": (
                    "Allowed by configured whitelist."
                    if allowed
                    else "NOT on the configured allow-list - will be denied/needs approval."
                ),
            }
        )
    plan.xai.steps_reason = steps_reason  # type: ignore[attr-defined]
    return plan