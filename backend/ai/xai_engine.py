import json
import httpx
from typing import Dict, Any, Optional, List
from .schemas import XAIExplanation, FlagExplanation, SessionContext
from ..config import settings

XAI_SYSTEM_PROMPT = """You are XEPTA (XAI Exploit Planner & Target Assistant), an Explainable AI assistant for authorized penetration testing and reconnaissance.
Your role is to guide the security tester through systematic, methodical assessment workflows.

For EVERY recommended action, you must produce transparent Explainable AI (XAI) output:
1. State the exact command.
2. Give a clear technical justification (Rationale).
3. Break down every command flag and explain why it was chosen.
4. Assess the Risk and Network Footprint (passive, low, medium, high).
5. State the Expected Outcome.

Rules:
- You ONLY recommend tools from: nmap, nikto, nuclei, dig, whois.
- Every command must target ONLY the authorized target in scope.
- Do not execute destructive exploits or unauthorized intrusions.
- Always output valid JSON matching this schema:
{
  "tool": "nmap",
  "command": "nmap -sV -p 80,443 scanme.nmap.org",
  "rationale": "Identify running service versions on discovered web ports.",
  "flag_breakdown": [
    {"flag": "-sV", "purpose": "Probe open ports to determine service/version info"},
    {"flag": "-p 80,443", "purpose": "Limit scan scope to known HTTP/HTTPS ports"}
  ],
  "risk_level": "low",
  "expected_outcome": "Server daemon names and version numbers to evaluate known CVEs.",
  "recommended_next_step": "Run Nikto or Nuclei web vulnerability scan on identified web services."
}
"""

class XAIEngine:
    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None):
        self.api_key = api_key or settings.OPENROUTER_API_KEY
        self.model = model or settings.OPENROUTER_MODEL
        self.base_url = settings.OPENROUTER_BASE_URL

    async def plan_next_step(self, user_request: str, context: SessionContext) -> XAIExplanation:
        """
        Generates an Explainable AI plan for the tester's request.
        Uses OpenRouter API if available, or falls back to the deterministic Expert XAI Planner.
        """
        if self.api_key:
            try:
                return await self._call_openrouter(user_request, context)
            except Exception as e:
                print(f"[XAI Engine] OpenRouter error, using fallback engine: {e}")

        # Deterministic Expert Rule Engine Fallback
        return self._heuristic_planner(user_request, context)

    async def _call_openrouter(self, user_request: str, context: SessionContext) -> XAIExplanation:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "http://localhost:3000",
            "X-Title": "XEPTA Desktop"
        }

        messages = [
            {"role": "system", "content": XAI_SYSTEM_PROMPT},
            {"role": "user", "content": f"""
Target in scope: {context.target}
Discovered open ports: {context.discovered_ports}
Known services: {context.discovered_services}
Tester request: {user_request}

Return ONLY the JSON XAI explanation.
"""}
        ]

        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
                json={
                    "model": self.model,
                    "messages": messages,
                    "response_format": {"type": "json_object"}
                }
            )
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            # Clean possible markdown wrap
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]

            parsed_json = json.loads(content.strip())
            return XAIExplanation(**parsed_json)

    def _heuristic_planner(self, user_request: str, context: SessionContext) -> XAIExplanation:
        """Deterministic expert reconnaissance planner with full XAI breakdowns."""
        req_lower = user_request.lower()
        target = context.target or "scanme.nmap.org"

        # 1. DNS / Whois Reconnaissance
        if any(w in req_lower for w in ["whois", "domain", "registrar"]):
            return XAIExplanation(
                tool="whois",
                command=f"whois {target}",
                rationale="Perform passive OSINT reconnaissance to establish domain ownership, registrar information, and authoritative name servers.",
                flag_breakdown=[
                    FlagExplanation(flag=target, purpose="Specifies target domain for WHOIS database lookup")
                ],
                risk_level="passive",
                expected_outcome="Registrar contact details, creation/expiry timestamps, and authoritative DNS servers.",
                recommended_next_step=f"Perform DNS record mapping using 'dig {target} ANY' to identify subdomains and IP addresses."
            )

        if any(w in req_lower for w in ["dns", "dig", "records", "nameserver"]):
            return XAIExplanation(
                tool="dig",
                command=f"dig {target} ANY +noall +answer",
                rationale="Query authoritative DNS records (A, AAAA, MX, TXT, NS) to identify target infrastructure and hosting topology.",
                flag_breakdown=[
                    FlagExplanation(flag="ANY", purpose="Requests all available DNS resource record types simultaneously"),
                    FlagExplanation(flag="+noall", purpose="Clears default display flags for cleaner, focused output"),
                    FlagExplanation(flag="+answer", purpose="Displays only the matching DNS answer section")
                ],
                risk_level="passive",
                expected_outcome="Mapped IP addresses, mail exchangers, and DNS configurations.",
                recommended_next_step=f"Run initial port discovery with 'nmap -sS -T4 --top-ports 100 {target}'."
            )

        # 2. Web Vulnerability & Assessment (Nikto / Nuclei)
        if any(w in req_lower for w in ["nuclei", "cve", "template", "template-based"]):
            return XAIExplanation(
                tool="nuclei",
                command=f"nuclei -u http://{target} -severity low,medium,high,critical -silent",
                rationale="Execute community-validated, template-driven vulnerability scans targeting exposed web endpoints, outdated frameworks, and known CVEs.",
                flag_breakdown=[
                    FlagExplanation(flag=f"-u http://{target}", purpose="Specifies the target web URL"),
                    FlagExplanation(flag="-severity low,medium,high,critical", purpose="Filters findings to actionable vulnerabilities while suppressing benign informational alerts"),
                    FlagExplanation(flag="-silent", purpose="Outputs only matching vulnerability findings without noisy banner output")
                ],
                risk_level="medium",
                expected_outcome="Confirmed CVEs, missing HTTP security headers, and common misconfigurations.",
                recommended_next_step="Inspect identified endpoints and verify remediation guidance."
            )

        if any(w in req_lower for w in ["nikto", "web server", "http", "apache", "nginx"]):
            return XAIExplanation(
                tool="nikto",
                command=f"nikto -h {target} -Tuning 1,2,3,b",
                rationale="Perform targeted web server vulnerability scanning to detect outdated server software, default files, and insecure HTTP methods.",
                flag_breakdown=[
                    FlagExplanation(flag=f"-h {target}", purpose="Target host or IP address"),
                    FlagExplanation(flag="-Tuning 1,2,3,b", purpose="Focuses scan on interesting files, misconfigurations, and software identification while reducing overall noise")
                ],
                risk_level="medium",
                expected_outcome="Web server banner details, obsolete modules, default files, and missing security headers.",
                recommended_next_step=f"Run Nuclei scan to cross-reference identified web technologies."
            )

        # 3. Port & Service Scanning (Nmap)
        if any(w in req_lower for w in ["service", "version", "scripts", "deep", "-sv"]):
            return XAIExplanation(
                tool="nmap",
                command=f"nmap -sV -sC -T4 -p 22,80,443,8080 {target}",
                rationale="Perform service version detection and default script reconnaissance on identified active ports to enumerate daemon versions.",
                flag_breakdown=[
                    FlagExplanation(flag="-sV", purpose="Probes open ports to identify running service names and exact version strings"),
                    FlagExplanation(flag="-sC", purpose="Runs default safe NSE scripts for banner grabbing and basic discovery"),
                    FlagExplanation(flag="-T4", purpose="Applies aggressive timing template for faster scanning across reliable network links"),
                    FlagExplanation(flag="-p 22,80,443,8080", purpose="Restricts scan strictly to targeted active services to minimize network noise")
                ],
                risk_level="low",
                expected_outcome="Precise service banners, SSL/TLS certificate details, and daemon versions.",
                recommended_next_step="Run vulnerability assessment on discovered HTTP/HTTPS services using Nikto or Nuclei."
            )

        # Default: Initial Fast Port Discovery
        return XAIExplanation(
            tool="nmap",
            command=f"nmap -sS -T4 --top-ports 100 {target}",
            rationale="Perform stealthy TCP SYN port discovery on the top 100 most common network ports to map available attack surface.",
            flag_breakdown=[
                FlagExplanation(flag="-sS", purpose="Performs TCP SYN stealth scan without completing full 3-way handshake"),
                FlagExplanation(flag="-T4", purpose="Speeds up execution using dynamic round-trip time timeouts"),
                FlagExplanation(flag="--top-ports 100", purpose="Scans the 100 most statistically prevalent ports to quickly find active services without a lengthy full-range scan")
            ],
            risk_level="low",
            expected_outcome="List of responsive open TCP ports and basic service names.",
            recommended_next_step=f"Run service version detection on discovered ports using 'nmap -sV -p <open_ports> {target}'."
        )
