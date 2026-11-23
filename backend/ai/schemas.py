from typing import List, Dict, Optional, Literal
from pydantic import BaseModel, Field

class FlagExplanation(BaseModel):
    flag: str
    purpose: str

class XAIExplanation(BaseModel):
    tool: str = Field(description="Name of the security tool (nmap, nikto, nuclei, dig, whois)")
    command: str = Field(description="Full command string to execute")
    rationale: str = Field(description="Detailed explanation of why this step is recommended")
    flag_breakdown: List[FlagExplanation] = Field(default_factory=list, description="Breakdown of each parameter and its function")
    risk_level: Literal["passive", "low", "medium", "high"] = Field(
        description="Assessment of network footprint and detectability"
    )
    expected_outcome: str = Field(description="Expected data or findings from this action")
    recommended_next_step: Optional[str] = Field(default=None, description="Next testing action to consider")

class TargetScope(BaseModel):
    target: str
    authorized: bool = True
    description: Optional[str] = None

class CommandRequest(BaseModel):
    command: str
    target: Optional[str] = None
    override_scope: bool = False

class ChatMessage(BaseModel):
    role: Literal["user", "assistant", "system"]
    content: str
    xai: Optional[XAIExplanation] = None
    command: Optional[str] = None
    findings: Optional[Dict] = None

class SessionContext(BaseModel):
    target: str
    authorized_targets: List[str] = []
    messages: List[ChatMessage] = []
    discovered_ports: List[int] = []
    discovered_services: List[Dict[str, str]] = []
    vulnerabilities: List[Dict] = []
