"""Configuration management for VaultShare."""

import base64
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent.parent
load_dotenv(BASE_DIR / ".env", override=False)


def _load_or_ephemeral_master_key() -> bytes:
    raw = os.environ.get("VAULTSHARE_MASTER_KEY", "").strip()
    if raw:
        decoded = base64.urlsafe_b64decode(raw.encode("utf-8"))
        if len(decoded) != 32:
            raise ValueError("VAULTSHARE_MASTER_KEY must decode to 32 bytes (256 bits)")
        return decoded
    return secrets.token_bytes(32)


@dataclass
class Settings:
    app_name: str = "VaultShare"
    version: str = "1.0.0"
    database_url: str = os.environ.get(
        "VAULTSHARE_DATABASE_URL", f"sqlite:///{(BASE_DIR / 'vaultshare.db').as_posix()}"
    )
    storage_dir: Path = Path(
        os.environ.get("VAULTSHARE_STORAGE_DIR", str(BASE_DIR / "storage" / "encrypted"))
    )
    jwt_secret: str = os.environ.get("VAULTSHARE_JWT_SECRET") or secrets.token_urlsafe(48)
    jwt_algorithm: str = os.environ.get("VAULTSHARE_JWT_ALGORITHM", "HS256")
    access_token_expire_minutes: int = int(
        os.environ.get("VAULTSHARE_ACCESS_TOKEN_EXPIRE_MINUTES", "60")
    )
    max_file_size_bytes: int = int(
        os.environ.get("VAULTSHARE_MAX_FILE_SIZE_BYTES", str(25 * 1024 * 1024))
    )
    master_key: bytes = field(default_factory=_load_or_ephemeral_master_key)
    allowed_extensions: set[str] = field(
        default_factory=lambda: {".pdf", ".docx", ".txt", ".png", ".jpg", ".jpeg", ".xlsx", ".csv", ".zip"}
    )
    cors_origins: list[str] = field(
        default_factory=lambda: [
            origin.strip()
            for origin in os.environ.get(
                "VAULTSHARE_CORS_ORIGINS",
                "http://localhost:5174,http://127.0.0.1:5174",
            ).split(",")
            if origin.strip()
        ]
    )


settings = Settings()
settings.storage_dir.mkdir(parents=True, exist_ok=True)
