"""Application configuration for NetShield AI."""

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent


@dataclass
class Settings:
    app_name: str = "NetShield AI"
    version: str = "1.0.0"
    database_url: str = os.environ.get(
        "NETSHIELD_DB_URL", f"sqlite:///{(BASE_DIR / 'netshield.db').as_posix()}"
    )
    eve_log_path: Path = Path(
        os.environ.get("NETSHIELD_EVE_LOG", str(BASE_DIR / "logs" / "eve.json"))
    )
    poll_interval_seconds: float = float(os.environ.get("NETSHIELD_POLL_INTERVAL", "1.0"))
    simulation_mode: bool = os.environ.get("NETSHIELD_SIMULATION_MODE", "true").lower() == "true"
    protected_ips: set[str] = field(
        default_factory=lambda: {"127.0.0.1", "::1", "0.0.0.0", "192.168.1.1"}
    )


settings = Settings()
