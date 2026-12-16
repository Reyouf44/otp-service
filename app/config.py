"""Service settings. Secrets must come from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass

MIN_SECRET_LENGTH = 32
_GENERATE_HINT = 'Generate one with: python -c "import secrets; print(secrets.token_urlsafe(48))"'


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


def _require_secret(name: str, value: str) -> None:
    if not value or len(value) < MIN_SECRET_LENGTH:
        raise ConfigError(
            f"{name} must be set to at least {MIN_SECRET_LENGTH} characters. {_GENERATE_HINT}"
        )


@dataclass(frozen=True)
class Settings:
    hmac_secret: str
    api_key: str
    db_path: str = "otp.db"
    code_ttl_seconds: int = 5 * 60
    max_attempts: int = 5
    rate_limit_max_sends: int = 3
    rate_limit_window_seconds: int = 10 * 60

    def __post_init__(self) -> None:
        _require_secret("OTP_HMAC_SECRET", self.hmac_secret)
        _require_secret("OTP_API_KEY", self.api_key)
        if self.api_key == self.hmac_secret:
            raise ConfigError("OTP_API_KEY and OTP_HMAC_SECRET must be different values.")

    @classmethod
    def from_env(cls) -> "Settings":
        for name in ("OTP_HMAC_SECRET", "OTP_API_KEY"):
            if not os.environ.get(name):
                raise ConfigError(
                    f"{name} is not set. The service will not start without it. See .env.example."
                )
        return cls(
            hmac_secret=os.environ["OTP_HMAC_SECRET"],
            api_key=os.environ["OTP_API_KEY"],
            db_path=os.environ.get("OTP_DB_PATH", "otp.db"),
        )
