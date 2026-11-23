import re
from typing import Dict, Any, List

def parse_dig(output: str) -> Dict[str, Any]:
    """Parses Dig DNS output into structured record sets."""
    result: Dict[str, Any] = {
        "tool": "dig",
        "records": [],
        "query_time": "",
        "server": ""
    }

    in_answer_section = False
    for line in output.splitlines():
        line_clean = line.strip()

        if ";; ANSWER SECTION:" in line_clean:
            in_answer_section = True
            continue
        elif line_clean.startswith(";;") and in_answer_section:
            in_answer_section = False

        if in_answer_section and line_clean and not line_clean.startswith(";"):
            # Format: domain TTL IN TYPE VALUE
            parts = re.split(r"\s+", line_clean)
            if len(parts) >= 5:
                result["records"].append({
                    "name": parts[0],
                    "ttl": parts[1],
                    "class": parts[2],
                    "type": parts[3],
                    "value": " ".join(parts[4:])
                })

        if "Query time:" in line_clean:
            result["query_time"] = line_clean.split(":", 1)[1].strip()
        elif "SERVER:" in line_clean:
            result["server"] = line_clean.split(":", 1)[1].strip()

    return result

def parse_whois(output: str) -> Dict[str, Any]:
    """Parses Whois registrar and domain details."""
    result: Dict[str, Any] = {
        "tool": "whois",
        "domain_name": "",
        "registrar": "",
        "creation_date": "",
        "expiry_date": "",
        "name_servers": [],
        "status": []
    }

    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip()

        if not val:
            continue

        if key in ["domain name", "domain"]:
            result["domain_name"] = val
        elif key in ["registrar", "sponsoring registrar"]:
            result["registrar"] = val
        elif key in ["creation date", "created", "registered on"]:
            result["creation_date"] = val
        elif key in ["registry expiry date", "expiration date", "expiry date"]:
            result["expiry_date"] = val
        elif key in ["name server", "nserver"]:
            result["name_servers"].append(val.lower())
        elif key in ["domain status", "status"]:
            result["status"].append(val)

    return result
