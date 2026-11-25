"""Data models for XEPTA.

Plain dataclasses (no Pydantic dependency) kept explicit so the API contract is
clear. All are JSON-serialisable via ``to_dict()``.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional


@dataclass
class ToolDef:
    """Definition of a supported security tool."""

    name: str
    description: str
    purpose: str
    example_args: list[str] | None = None
    risk: str = "low"


@dataclass
class ToolCall:
    """A single planned/executed tool invocation."""

    tool: str
    target: str
    args: list[str] = field(default_factory=list)
    status: str = "pending"  # pending | running | ok | failed | denied | skipped
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duration_s: Optional[float] = None
    timeout_s: Optional[int] = None
    summary: str = ""
    command: str = ""
    recovery_of: Optional[str] = None
    recovery_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class XAIRecord:
    """Explainable-AI record attached to each plan/step.

    Provides transparent reasoning for *why* a command was chosen, what it
    does, its risk, allow-list status and any alternatives.
    """

    request: str = ""
    interpretation: str = ""
    reasoning: list[str] = field(default_factory=list)
    alternatives: list[str] = field(default_factory=list)
    confidence: float = 0.5
    risk_notes: str = ""
    human_review_required: bool = False
    raw_reasoning: str = ""
    thinking: list[str] = field(default_factory=list)
    steps_reason: list[dict] = field(default_factory=list)
    excluded_tools: list[dict] = field(default_factory=list)
    recoveries: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    findings_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Plan:
    """Full plan produced by the planner for a user request."""

    id: str = ""
    intent: str = ""
    steps: list[ToolCall] = field(default_factory=list)
    xai: XAIRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "intent": self.intent,
            "steps": [s.to_dict() for s in self.steps],
            "xai": self.xai.to_dict() if self.xai else None,
        }


@dataclass
class Message:
    """One conversation message in the chat UI."""

    role: str  # user | assistant | system
    content: str
    plan: Plan | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "content": self.content,
            "plan": self.plan.to_dict() if self.plan else None,
        }