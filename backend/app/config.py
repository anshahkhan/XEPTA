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
CONFIG_FILE = BACKEND_DIR / "config.json"
DATA_DIR = BACKEND_DIR / "data"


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
            return int(self.get("XEPTA_TOOL_TIMEOUT", 120))
        except ValueError:
            return 120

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
        return self.get(
            "XEPTA_TOOL_WHITELIST",
            "nmap,nikto,nuclei,whois,dig,ping,host",
        ).lower().split(",")

    @property
    def data_dir(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        return DATA_DIR


def default_config():
    return Config()