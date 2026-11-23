import pytest
from backend.executor import SSHExecutor
from backend.parsers.dns_parser import parse_dig
from backend.parsers.nmap_parser import parse_nmap

@pytest.mark.asyncio
async def test_live_vm_dig():
    executor = SSHExecutor()
    res = await executor.execute_sync("dig scanme.nmap.org +short", authorized_targets=["scanme.nmap.org"])
    assert res["success"] is True, f"Failed: {res.get('error')}"
    assert "45.33.32.156" in res["stdout"]

@pytest.mark.asyncio
async def test_live_vm_nmap_top_port():
    executor = SSHExecutor()
    # Fast scan of port 80 to verify live tool execution on Kali VM
    res = await executor.execute_sync("nmap -p 80 scanme.nmap.org", authorized_targets=["scanme.nmap.org"])
    assert res["success"] is True
    parsed = parse_nmap(res["stdout"])
    assert len(parsed["hosts"]) > 0
    scanned_ports = [p["port"] for p in parsed["hosts"][0]["ports"]]
    assert 80 in scanned_ports
