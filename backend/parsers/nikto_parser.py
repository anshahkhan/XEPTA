import re
from typing import Dict, Any, List

def parse_nikto(output: str) -> Dict[str, Any]:
    """Parses Nikto console output into structured web server findings."""
    result: Dict[str, Any] = {
        "tool": "nikto",
        "target_ip": "",
        "target_hostname": "",
        "target_port": 80,
        "server_banner": "",
        "findings": [],
        "headers_found": []
    }

    for line in output.splitlines():
        line_clean = line.strip()
        if not line_clean.startswith("+"):
            continue

        content = line_clean.lstrip("+").strip()

        if content.startswith("Target IP:"):
            result["target_ip"] = content.split(":", 1)[1].strip()
        elif content.startswith("Target Hostname:"):
            result["target_hostname"] = content.split(":", 1)[1].strip()
        elif content.startswith("Target Port:"):
            try:
                result["target_port"] = int(content.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif content.startswith("Server:"):
            result["server_banner"] = content.split(":", 1)[1].strip()
        elif "retrieved header" in content.lower():
            result["headers_found"].append(content)
        elif content.startswith("OSVDB") or "error" in content.lower() or "vulnerable" in content.lower() or "/" in content:
            # Nikto finding line
            result["findings"].append({
                "description": content,
                "severity": "medium" if "vulnerable" in content.lower() else "info"
            })

    return result
