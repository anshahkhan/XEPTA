import re
from typing import Dict, Any, List

def parse_nmap(output: str) -> Dict[str, Any]:
    """Parses standard Nmap text output into structured port, service, and host details."""
    result: Dict[str, Any] = {
        "tool": "nmap",
        "hosts": [],
        "open_ports": [],
        "services": [],
        "os_matches": [],
        "raw_summary": ""
    }

    current_host = None
    lines = output.splitlines()

    # Regex patterns
    port_pattern = re.compile(r"^(\d+)/(tcp|udp)\s+(\w+)\s+([^\s]+)\s*(.*)$")
    host_pattern = re.compile(r"Nmap scan report for\s+(?:([^\s()]+)\s+\(([^)]+)\)|([^\s()]+))")

    for line in lines:
        line_clean = line.strip()

        # Host line
        host_match = host_pattern.search(line_clean)
        if host_match:
            hostname = host_match.group(1) or host_match.group(3)
            ip = host_match.group(2) or host_match.group(3)
            current_host = {"hostname": hostname, "ip": ip, "ports": []}
            result["hosts"].append(current_host)
            continue

        # Port line: 22/tcp open ssh OpenSSH 9.8p1
        port_match = port_pattern.match(line_clean)
        if port_match:
            port_num = int(port_match.group(1))
            proto = port_match.group(2)
            state = port_match.group(3)
            service = port_match.group(4)
            version = port_match.group(5).strip()

            port_info = {
                "port": port_num,
                "protocol": proto,
                "state": state,
                "service": service,
                "version": version
            }
            if state.lower() == "open":
                result["open_ports"].append(port_num)
                result["services"].append({
                    "port": f"{port_num}/{proto}",
                    "service": service,
                    "version": version
                })

            if current_host:
                current_host["ports"].append(port_info)
            continue

        # OS detection line
        if line_clean.startswith("OS details:") or line_clean.startswith("Aggressive OS guesses:"):
            os_guess = line_clean.split(":", 1)[1].strip()
            result["os_matches"].extend([g.strip() for g in os_guess.split(",")])

        # Summary line
        if "Nmap done:" in line_clean:
            result["raw_summary"] = line_clean

    return result
