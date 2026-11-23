import os
from typing import List
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

class Settings(BaseModel):
    # SSH Execution Target (Kali Linux VM)
    SSH_HOST: str = os.getenv("XEPTA_SSH_HOST", "127.0.0.1")
    SSH_PORT: int = int(os.getenv("XEPTA_SSH_PORT", "2222"))
    SSH_USER: str = os.getenv("XEPTA_SSH_USER", "kali")
    SSH_PASSWORD: str = os.getenv("XEPTA_SSH_PASS", "kali")

    # AI Configuration (OpenRouter API)
    OPENROUTER_API_KEY: str = os.getenv("OPENROUTER_API_KEY", "")
    OPENROUTER_MODEL: str = os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free")
    OPENROUTER_BASE_URL: str = "https://openrouter.ai/api/v1"

    # Authorized Scopes (Allowed targets for scanning)
    AUTHORIZED_TARGETS: List[str] = [
        "scanme.nmap.org",
        "127.0.0.1",
        "localhost",
        "10.0.2.15",
        "10.0.2.2"
    ]

    # Approved Tools
    APPROVED_TOOLS: List[str] = ["nmap", "nikto", "nuclei", "dig", "whois"]

    # Tool Execution Timeout (seconds)
    EXEC_TIMEOUT: int = 300

settings = Settings()
