"""Configuration handling for XEPTA backend.

Environment variables and a small JSON config file are used so the AI provider
API key is never hard-coded.
"""

import json
import os
from pathlib import Path


# Base directories
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
WORKSPACE_ROOT = PROJECT_ROOT.parent
CONFIG_FILE = BACKEND_DIR / "config.json"
DATA_DIR = BACKEND_DIR / "data"

def _load_env_file(path: Path):
    """Loads key=value pairs from a .env file into os.environ if not already set."""
    if not path.is_file():
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip("'\"")
                if k and k not in os.environ:
                    os.environ[k] = v
    except OSError:
        pass

# Automatically load .env from backend directory, project root, or workspace root
for candidate in [BACKEND_DIR / ".env", PROJECT_ROOT / ".env", WORKSPACE_ROOT / ".env"]:
    _load_env_file(candidate)


class Config:
    """Holds runtime configuration, loaded from env + a JSON config file."""

    def __init__(self, config_path=None):
        self._data = {}
        if config_path:
            self._load_file(config_path)
        elif CONFIG_FILE.exists():
            self._load_file(CONFIG_FILE)

    def _load_file(self, path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                self._data.update(json.load(fh))
        except (json.JSONDecodeError, OSError):
            pass

    # --- accessors ----------------------------------------------------------
    def get(self, key, default=None):
        if key in os.environ:
            return os.environ[key]
        return self._data.get(key, default)

    # --- convenience --------------------------------------------------------
    @property
    def host(self):
        return self.get("XEPTA_HOST", "127.0.0.1")

    @property
    def port(self):
        try:
            return int(self.get("XEPTA_PORT", 8737))
        except ValueError:
            return 8737

    @property
    def provider_base_url(self):
        # OpenRouter-compatible chat completions endpoint
        return self.get(
            "XEPTA_PROVIDER_URL",
            "https://openrouter.ai/api/v1/chat/completions",
        )

    @property
    def api_key(self):
        return self.get("XEPTA_API_KEY", "") or self._data.get("api_key", "")

    @property
    def model(self):
        return self.get("XEPTA_MODEL", "deepseek/deepseek-chat")

    @property
    def tool_timeout(self):
        try:
            return int(self.get("XEPTA_TOOL_TIMEOUT", 300))
        except ValueError:
            return 300

    @property
    def sandbox_mode(self):
        """allow | restrict | dryrun

        - allow:  run approved tools directly (normal dev mode)
        - restrict: only permit the tool whitelist
        - dryrun:  never run anything, just show what would run
        """
        return self.get("XEPTA_SANDBOX", "restrict").lower()

    @property
    def tool_whitelist(self):
        return [
            t.strip()
            for t in self.get(
                "XEPTA_TOOL_WHITELIST",
                (
                    "nmap,nikto,nuclei,whois,dig,ping,host,gobuster,whatweb,"
                    "wafw00f,sslscan,traceroute,curl,wsl_run,wsl_exec,wsl_install,"
                    "crtsh_subdomains,rdap_asn_lookup,dns_security_audit,"
                    "cve_nvd_search,cisa_kev_check,security_headers_grader,"
                    "export_assessment_report"
                ),
            ).lower().split(",")
            if t.strip()
        ]

    @property
    def mcp_enabled(self):
        return str(self.get("XEPTA_MCP_ENABLED", "true")).lower() in ("1", "true", "yes", "on")

    @property
    def mcp_servers(self):
        raw = self.get("XEPTA_MCP_SERVERS", None)
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str) and raw.strip():
            try:
                loaded = json.loads(raw)
                return loaded if isinstance(loaded, dict) else {}
            except json.JSONDecodeError:
                return {}
        return {}

    @property
    def wsl_distro(self):
        return (self.get("XEPTA_WSL_DISTRO", "Ubuntu") or "").strip()

    @property
    def wsl_user(self):
        return (self.get("XEPTA_WSL_USER", "") or "").strip()

    @property
    def ssh_host(self):
        return (self.get("XEPTA_SSH_HOST", "") or "").strip()

    @property
    def ssh_port(self):
        try:
            return int(self.get("XEPTA_SSH_PORT", 2222))
        except ValueError:
            return 2222

    @property
    def ssh_user(self):
        return self.get("XEPTA_SSH_USER", "")

    @property
    def ssh_pass(self):
        return self.get("XEPTA_SSH_PASS", "")

    @property
    def execution_runtime(self):
        import shutil

        if self.wsl_distro and (shutil.which("wsl") or shutil.which("wsl.exe")):
            return f"wsl:{self.wsl_distro}"
        if self.ssh_host:
            return f"ssh:{self.ssh_host}:{self.ssh_port}"
        return "local"

    @property
    def data_dir(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        return DATA_DIR


def default_config():
    return Config()