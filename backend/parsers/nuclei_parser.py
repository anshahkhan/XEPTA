import json
import re
from typing import Dict, Any, List

def parse_nuclei(output: str) -> Dict[str, Any]:
    """Parses Nuclei JSONL or formatted CLI output into structured vulnerability findings."""
    result: Dict[str, Any] = {
        "tool": "nuclei",
        "findings": [],
        "severity_counts": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0
        }
    }

    # Matches Nuclei default CLI output: [template-id] [protocol] [severity] url [extra]
    cli_pattern = re.compile(r"\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(?:\s+\[([^\]]+)\])?")

    for line in output.splitlines():
        line_clean = line.strip()
        if not line_clean:
            continue

        # Try parsing JSONL first
        if line_clean.startswith("{") and line_clean.endswith("}"):
            try:
                data = json.loads(line_clean)
                info = data.get("info", {})
                severity = info.get("severity", "info").lower()
                finding = {
                    "template_id": data.get("template-id", data.get("templateID", "")),
                    "name": info.get("name", ""),
                    "severity": severity,
                    "matched_at": data.get("matched-at", ""),
                    "description": info.get("description", ""),
                    "cve_id": (info.get("classification") or {}).get("cve-id", []),
                    "type": data.get("type", "")
                }
                result["findings"].append(finding)
                if severity in result["severity_counts"]:
                    result["severity_counts"][severity] += 1
                continue
            except json.JSONDecodeError:
                pass

        # Parse formatted CLI output
        match = cli_pattern.search(line_clean)
        if match:
            template_id = match.group(1)
            proto = match.group(2)
            severity = match.group(3).lower()
            matched_url = match.group(4)
            extra = match.group(5) or ""

            finding = {
                "template_id": template_id,
                "name": template_id.replace("-", " ").title(),
                "severity": severity if severity in result["severity_counts"] else "info",
                "matched_at": matched_url,
                "protocol": proto,
                "extra": extra
            }
            result["findings"].append(finding)
            if severity in result["severity_counts"]:
                result["severity_counts"][severity] += 1

    return result
