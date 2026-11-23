from backend.parsers.nmap_parser import parse_nmap
from backend.parsers.nuclei_parser import parse_nuclei
from backend.parsers.dns_parser import parse_dig, parse_whois

def test_parse_nmap():
    sample_output = """
Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for scanme.nmap.org (45.33.32.156)
Host is up (0.12s latency).
Not shown: 98 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 6.6.1p1 Ubuntu
80/tcp   open  http    Apache httpd 2.4.7 ((Ubuntu))
Nmap done: 1 IP address (1 host up) scanned in 2.14 seconds
"""
    result = parse_nmap(sample_output)
    assert 22 in result["open_ports"]
    assert 80 in result["open_ports"]
    assert len(result["services"]) == 2
    assert result["services"][0]["service"] == "ssh"
    assert "OpenSSH" in result["services"][0]["version"]

def test_parse_nuclei_jsonl():
    sample_jsonl = '{"template-id":"tech-detect","info":{"name":"Wappalyzer Technology Detection","severity":"info","description":"Identified Apache"},"matched-at":"http://scanme.nmap.org"}\n{"template-id":"cve-2021-41773","info":{"name":"Apache Path Traversal","severity":"critical","description":"RCE vulnerability"},"matched-at":"http://scanme.nmap.org/cgi-bin/"}'
    result = parse_nuclei(sample_jsonl)
    assert len(result["findings"]) == 2
    assert result["severity_counts"]["critical"] == 1
    assert result["severity_counts"]["info"] == 1
    assert result["findings"][1]["template_id"] == "cve-2021-41773"

def test_parse_dig():
    sample_dig = """
;; ANSWER SECTION:
scanme.nmap.org.	300	IN	A	45.33.32.156

;; Query time: 48 msec
;; SERVER: 192.168.1.1#53(192.168.1.1)
"""
    result = parse_dig(sample_dig)
    assert len(result["records"]) == 1
    assert result["records"][0]["type"] == "A"
    assert result["records"][0]["value"] == "45.33.32.156"
    assert result["query_time"] == "48 msec"
