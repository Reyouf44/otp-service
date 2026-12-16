"""Service settings. The HMAC secret must come from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass

MIN_SECRET_LENGTH = 32


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    hmac_secret: str
    db_path: str = "otp.db"
    code_ttl_seconds: int = 5 * 60
    max_attempts: int = 5
    rate_limit_max_sends: int = 3
    rate_limit_window_seconds: int = 10 * 60

    def __post_init__(self) -> None:
        if not self.hmac_secret or len(self.hmac_secret) < MIN_SECRET_LENGTH:
            raise ConfigError(
                f"OTP_HMAC_SECRET must be set to at least {MIN_SECRET_LENGTH} characters. "
                'Generate one with: python -c "import secrets; print(secrets.token_urlsafe(48))"'
            )

    @classmethod
    def from_env(cls) -> "Settings":
        secret = os.environ.get("OTP_HMAC_SECRET", "")
        if not secret:
            raise ConfigError(
                "OTP_HMAC_SECRET is not set. The service will not start without it. "
                "See .env.example."
            )
        return cls(
            hmac_secret=secret,
            db_path=os.environ.get("OTP_DB_PATH", "otp.db"),
        )
