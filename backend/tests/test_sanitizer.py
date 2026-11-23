import pytest
from backend.sanitizer import CommandSanitizer, SecurityValidationError

def test_valid_approved_command():
    cmd = "nmap -sS -T4 scanme.nmap.org"
    binary, tokens = CommandSanitizer.sanitize_and_validate(cmd, authorized_targets=["scanme.nmap.org"])
    assert binary == "nmap"
    assert tokens == ["nmap", "-sS", "-T4", "scanme.nmap.org"]

def test_unapproved_binary_rejected():
    cmd = "curl https://evil.com"
    with pytest.raises(SecurityValidationError) as exc:
        CommandSanitizer.sanitize_and_validate(cmd, authorized_targets=["scanme.nmap.org"])
    assert "not in the approved tools list" in str(exc.value)

def test_shell_injection_blocked():
    malicious_commands = [
        "nmap -sS scanme.nmap.org; cat /etc/passwd",
        "nmap -sS scanme.nmap.org && whoami",
        "nmap -sS scanme.nmap.org | bash",
        "nmap -sS `id`",
        "nmap -sS $(whoami)",
        "nmap -sS scanme.nmap.org > /tmp/out"
    ]
    for bad_cmd in malicious_commands:
        with pytest.raises(SecurityValidationError):
            CommandSanitizer.sanitize_and_validate(bad_cmd, authorized_targets=["scanme.nmap.org"])

def test_scope_authorization_enforcement():
    cmd = "nmap -sS 8.8.8.8"
    with pytest.raises(SecurityValidationError) as exc:
        CommandSanitizer.sanitize_and_validate(cmd, authorized_targets=["scanme.nmap.org"])
    assert "outside the authorized testing scope" in str(exc.value)

def test_cidr_scope_authorization():
    authorized = ["192.168.1.0/24"]
    assert CommandSanitizer.is_scope_authorized("192.168.1.50", authorized) is True
    assert CommandSanitizer.is_scope_authorized("10.0.0.1", authorized) is False
