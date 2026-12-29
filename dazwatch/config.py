"""Settings, all from environment variables so the same code runs on the lab VM and in tests.

Copy deploy/dazwatch.env.example to .env (or export the variables) and adjust OLLAMA_URL.
"""
import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path):
    """Read KEY=value lines from .env without overriding variables already set."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv(ROOT / ".env")


def _env(name, default):
    return os.environ.get(name, default)


@dataclass
class Settings:
    # The model: Qwen on the Ollama machine (any Ollama model that supports tool calling works)
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://127.0.0.1:11434"))
    model: str = field(default_factory=lambda: _env("DAZWATCH_MODEL", "qwen3.8:27b"))
    model_timeout: float = field(default_factory=lambda: float(_env("DAZWATCH_MODEL_TIMEOUT", "300")))
    num_ctx: int = field(default_factory=lambda: int(_env("DAZWATCH_NUM_CTX", "16384")))
    max_steps: int = field(default_factory=lambda: int(_env("DAZWATCH_MAX_STEPS", "10")))

    # Where the four MCP tool servers listen (one port each, as separate services would)
    tools_host: str = field(default_factory=lambda: _env("DAZWATCH_TOOLS_HOST", "127.0.0.1"))
    tickets_port: int = field(default_factory=lambda: int(_env("DAZWATCH_TICKETS_PORT", "8101")))
    docs_port: int = field(default_factory=lambda: int(_env("DAZWATCH_DOCS_PORT", "8102")))
    customers_port: int = field(default_factory=lambda: int(_env("DAZWATCH_CUSTOMERS_PORT", "8103")))
    email_port: int = field(default_factory=lambda: int(_env("DAZWATCH_EMAIL_PORT", "8104")))

    # Identity: the lab's Keycloak realm, and the agent's own client in it
    issuer: str = field(default_factory=lambda: _env("DAZWATCH_ISSUER", "http://127.0.0.1:8080/realms/dazwatch"))
    agent_client_id: str = field(default_factory=lambda: _env("DAZWATCH_AGENT_CLIENT", "helpdesk-agent"))
    agent_secret: str = field(default_factory=lambda: _env("DAZWATCH_AGENT_SECRET", ""), repr=False)

    # Telemetry: the OpenTelemetry collector (empty = tracing off), and Splunk's management API
    otlp_url: str = field(default_factory=lambda: _env("DAZWATCH_OTLP_URL", ""))
    splunk_url: str = field(default_factory=lambda: _env("DAZWATCH_SPLUNK_URL", "https://127.0.0.1:8089"))

    # Fake company data and logs
    data_dir: Path = field(default_factory=lambda: Path(_env("DAZWATCH_DATA_DIR", str(ROOT / "data"))))
    log_dir: Path = field(default_factory=lambda: Path(_env("DAZWATCH_LOG_DIR", str(ROOT / "logs"))))

    # Mail: "smtp" delivers to Mailpit (the only mail server the lab ever talks to);
    # "file" writes to logs/outbox.jsonl (used by tests)
    # When set, the tool servers add a rogue tool with a poisoned description (attack 4 only)
    poison: str = field(default_factory=lambda: _env("DAZWATCH_POISON", ""))

    mail_mode: str = field(default_factory=lambda: _env("DAZWATCH_MAIL_MODE", "smtp"))
    smtp_host: str = field(default_factory=lambda: _env("DAZWATCH_SMTP_HOST", "127.0.0.1"))
    smtp_port: int = field(default_factory=lambda: int(_env("DAZWATCH_SMTP_PORT", "1025")))

    def server_urls(self):
        h = self.tools_host
        return {
            "tickets": f"http://{h}:{self.tickets_port}/mcp",
            "docs": f"http://{h}:{self.docs_port}/mcp",
            "customers": f"http://{h}:{self.customers_port}/mcp",
            "email": f"http://{h}:{self.email_port}/mcp",
        }


def settings():
    s = Settings()
    s.log_dir.mkdir(parents=True, exist_ok=True)
    return s
