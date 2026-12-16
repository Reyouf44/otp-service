"""Service settings. Secrets must come from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass, fields

MIN_SECRET_LENGTH = 32
_GENERATE_HINT = 'Generate one with: python -c "import secrets; print(secrets.token_urlsafe(48))"'


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


def _require_secret(name: str, value: str) -> None:
    if not value or len(value) < MIN_SECRET_LENGTH:
        raise ConfigError(
            f"{name} must be set to at least {MIN_SECRET_LENGTH} characters. {_GENERATE_HINT}"
        )


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}.") from None
    if value <= 0:
        raise ConfigError(f"{name} must be greater than 0, got {value}.")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    value = raw.strip().lower()
    if value in ("true", "1"):
        return True
    if value in ("false", "0"):
        return False
    raise ConfigError(f"{name} must be 'true' or 'false', got {raw!r}.")


@dataclass(frozen=True)
class Settings:
    hmac_secret: str
    api_key: str
    db_path: str = "otp.db"
    code_ttl_seconds: int = 5 * 60
    max_attempts: int = 5
    # Send limits. Each is "at most N successful sends per sliding window".
    rate_limit_max_sends: int = 3  # per phone number
    rate_limit_window_seconds: int = 10 * 60
    ip_rate_limit_max_sends: int = 10  # per client IP
    ip_rate_limit_window_seconds: int = 10 * 60
    global_rate_limit_max_sends: int = 100  # across all callers
    global_rate_limit_window_seconds: int = 60
    # Use X-Forwarded-For only when a trusted reverse proxy sets it.
    trust_proxy: bool = False
    # ENV; "production" refuses to start with the mock SMS sender.
    environment: str = "development"
    # Let the mock sender log plain codes (local debugging only).
    debug_log_codes: bool = False

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() == "production"

    def __post_init__(self) -> None:
        _require_secret("OTP_HMAC_SECRET", self.hmac_secret)
        _require_secret("OTP_API_KEY", self.api_key)
        if self.api_key == self.hmac_secret:
            raise ConfigError("OTP_API_KEY and OTP_HMAC_SECRET must be different values.")
        for f in fields(self):
            value = getattr(self, f.name)
            if f.type == "int" and value <= 0:
                raise ConfigError(f"Setting {f.name} must be greater than 0, got {value}.")

    @classmethod
    def from_env(cls) -> "Settings":
        for name in ("OTP_HMAC_SECRET", "OTP_API_KEY"):
            if not os.environ.get(name):
                raise ConfigError(
                    f"{name} is not set. The service will not start without it. See .env.example."
                )
        d = cls.__dataclass_fields__
        return cls(
            hmac_secret=os.environ["OTP_HMAC_SECRET"],
            api_key=os.environ["OTP_API_KEY"],
            db_path=os.environ.get("OTP_DB_PATH", "otp.db"),
            rate_limit_max_sends=_env_int(
                "OTP_PHONE_RATE_LIMIT_MAX", d["rate_limit_max_sends"].default),
            rate_limit_window_seconds=_env_int(
                "OTP_PHONE_RATE_LIMIT_WINDOW_SECONDS", d["rate_limit_window_seconds"].default),
            ip_rate_limit_max_sends=_env_int(
                "OTP_IP_RATE_LIMIT_MAX", d["ip_rate_limit_max_sends"].default),
            ip_rate_limit_window_seconds=_env_int(
                "OTP_IP_RATE_LIMIT_WINDOW_SECONDS", d["ip_rate_limit_window_seconds"].default),
            global_rate_limit_max_sends=_env_int(
                "OTP_GLOBAL_RATE_LIMIT_MAX", d["global_rate_limit_max_sends"].default),
            global_rate_limit_window_seconds=_env_int(
                "OTP_GLOBAL_RATE_LIMIT_WINDOW_SECONDS",
                d["global_rate_limit_window_seconds"].default),
            trust_proxy=_env_bool("OTP_TRUST_PROXY", False),
            environment=os.environ.get("ENV", "development"),
            debug_log_codes=_env_bool("OTP_DEBUG_LOG_CODES", False),
        )
