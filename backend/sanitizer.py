import re
import shlex
import ipaddress
from typing import Tuple, List, Optional
from urllib.parse import urlparse
from .config import settings

# Characters strictly forbidden in command strings to prevent shell escaping/chaining
DANGEROUS_CHARS_REGEX = re.compile(r"[;&|`$<>\r\n\\!(){}]")

class SecurityValidationError(Exception):
    """Raised when a command violates safety, scope, or sanitization rules."""
    pass

class CommandSanitizer:
    @staticmethod
    def is_scope_authorized(target_str: str, authorized_list: Optional[List[str]] = None) -> bool:
        """Check if target host, IP, or domain is within authorized scope."""
        if authorized_list is None:
            authorized_list = settings.AUTHORIZED_TARGETS

        # Normalize target (strip protocol or port if present)
        clean_target = target_str.strip()
        if clean_target.startswith(("http://", "https://")):
            parsed = urlparse(clean_target)
            clean_target = parsed.hostname or clean_target
        elif ":" in clean_target and not clean_target.startswith("["): # e.g. host:port
            clean_target = clean_target.split(":")[0]

        clean_target = clean_target.lower()

        for auth in authorized_list:
            auth_clean = auth.strip().lower()
            if auth_clean == clean_target:
                return True

            # Check CIDR match if authorized is a network range
            try:
                auth_net = ipaddress.ip_network(auth_clean, strict=False)
                target_ip = ipaddress.ip_address(clean_target)
                if target_ip in auth_net:
                    return True
            except ValueError:
                pass

            # Subdomain match
            if auth_clean.startswith("*."):
                domain_suffix = auth_clean[2:]
                if clean_target.endswith(domain_suffix):
                    return True

        return False

    @classmethod
    def sanitize_and_validate(cls, raw_command: str, authorized_targets: Optional[List[str]] = None) -> Tuple[str, List[str]]:
        """
        Validates:
        1. Absence of dangerous shell metacharacters.
        2. Binary is an approved security tool.
        3. Target is within authorized scope.
        Returns:
            Tuple of (binary_name, sanitized_argument_tokens)
        """
        if not raw_command or not raw_command.strip():
            raise SecurityValidationError("Empty command provided.")

        raw_trimmed = raw_command.strip()

        # Check for dangerous metacharacters
        if DANGEROUS_CHARS_REGEX.search(raw_trimmed):
            raise SecurityValidationError(
                "Command contains forbidden shell metacharacters (e.g. ;, &&, |, `, $, <, >)."
            )

        try:
            tokens = shlex.split(raw_trimmed)
        except ValueError as e:
            raise SecurityValidationError(f"Invalid shell tokenization: {str(e)}")

        if not tokens:
            raise SecurityValidationError("No command tokens found.")

        binary = tokens[0].lower()
        # Handle path prefixes e.g. /usr/bin/nmap -> nmap
        if "/" in binary:
            binary = binary.split("/")[-1]

        if binary not in settings.APPROVED_TOOLS:
            raise SecurityValidationError(
                f"Binary '{binary}' is not in the approved tools list: {settings.APPROVED_TOOLS}"
            )

        # Identify potential targets among arguments
        args = tokens[1:]
        detected_targets = []
        dns_query_types = {"any", "a", "aaaa", "mx", "ns", "txt", "cname", "soa", "ptr", "srv"}

        for i, token in enumerate(args):
            token_lower = token.lower()
            # Skip known flag options starting with - or + (e.g. +short, +noall in dig)
            if token.startswith("-") or token.startswith("+"):
                continue
            # Skip standard DNS query types in dig
            if binary == "dig" and token_lower in dns_query_types:
                continue
            # Skip whois query flags/servers
            if binary == "whois" and (token.startswith("@") or token_lower in ["whois.verisign-grs.com", "whois.iana.org"]):
                continue
            # Check if previous flag expected a non-target parameter (e.g. -p 80, -oN file, -T 4)
            prev_token = args[i - 1] if i > 0 else ""
            if prev_token in [
                "-p", "-oN", "-oX", "-oG", "-t", "-u", "-d", "-r", "-timeout", "-c",
                "-T", "--top-ports", "-m", "-max-rate", "-min-rate", "-Tuning", "-severity"
            ]:
                continue
            detected_targets.append(token)

        # Validate detected targets against scope
        if detected_targets:
            for t in detected_targets:
                if not cls.is_scope_authorized(t, authorized_targets):
                    raise SecurityValidationError(
                        f"Target '{t}' is outside the authorized testing scope!"
                    )

        return binary, tokens
