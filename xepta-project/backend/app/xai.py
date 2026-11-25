"""Explainable AI (XAI) helpers for XEPTA.

Adds human-readable justifications, model thinking chain-of-thought,
and per-step reasoning so the user can see *why* each command was chosen.
"""

from __future__ import annotations

from .models import Plan, XAIRecord

_RISK_LABEL = {"low": "Low risk", "medium": "Medium risk", "high": "High risk"}


def enrich_plan(plan: Plan, tools_catalog: list[dict]) -> Plan:
    """Attach extra reasoning text and preserve LLM tester thinking steps."""
    if not plan.xai:
        plan.xai = XAIRecord(request="", interpretation=plan.intent)
    tool_by_name = {t["name"]: t for t in tools_catalog}
    steps_reason = []

    target_names = list({s.target for s in plan.steps if s.target})
    target_str = ", ".join(target_names) if target_names else "target"

    # Preserve model-generated tester thinking if available, otherwise synthesize cleanly
    existing_thinking = list(plan.xai.thinking or [])
    if not existing_thinking:
        existing_thinking = [
            f"Target Triage: Evaluated '{target_str}' and selected {len(plan.steps)} targeted step(s) out of {len(tools_catalog)} available tools.",
        ]

    for i, step in enumerate(plan.steps, start=1):
        meta = tool_by_name.get(step.tool)
        desc = meta["description"] if meta else "security tool"
        allowed = meta["allowed"] if meta else False
        risk = meta.get("risk", "low") if meta else "low"

        llm_reason = (
            step.recovery_reason
            or (
                plan.xai.reasoning[i - 1]
                if i - 1 < len(plan.xai.reasoning) and plan.xai.reasoning[i - 1]
                else f"Selected to perform {desc.lower()} against {step.target}."
            )
        )
        flags_str = " ".join(step.args) if step.args else "(standard safe defaults)"
        steps_reason.append(
            {
                "step_num": i,
                "tool": step.tool,
                "target": step.target,
                "command": step.command or f"{step.tool} {' '.join(step.args)} {step.target}".strip(),
                "flags": flags_str,
                "what_it_does": desc,
                "why": llm_reason,
                "risk": risk,
                "allowed": allowed,
                "timeout_s": step.timeout_s,
                "recovery_of": step.recovery_of,
                "allow_note": (
                    "Allowed by whitelist policy"
                    if allowed
                    else "Blocked by whitelist policy"
                ),
            }
        )

    plan.xai.thinking = existing_thinking
    plan.xai.steps_reason = steps_reason
    return plan
