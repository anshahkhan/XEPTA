from .nmap_parser import parse_nmap
from .nuclei_parser import parse_nuclei
from .nikto_parser import parse_nikto
from .dns_parser import parse_dig, parse_whois

def parse_tool_output(binary: str, raw_output: str):
    b = binary.lower().strip()
    if "nmap" in b:
        return parse_nmap(raw_output)
    elif "nuclei" in b:
        return parse_nuclei(raw_output)
    elif "nikto" in b:
        return parse_nikto(raw_output)
    elif "dig" in b:
        return parse_dig(raw_output)
    elif "whois" in b:
        return parse_whois(raw_output)
    return {"raw": raw_output}
