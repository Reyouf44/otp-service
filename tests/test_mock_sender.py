"""The mock sender must not leak codes, and must not run in production."""

from __future__ import annotations

import dataclasses
import logging

import pytest
from fastapi.testclient import TestClient

from app import security
from app.config import ConfigError, Settings
from app.main import create_app
from app.sender import MockSender
from tests.conftest import PHONE, TEST_API_KEY, TEST_SECRET

FIXED_CODE = "424242"


@pytest.fixture
def fixed_code(monkeypatch):
    monkeypatch.setattr(security, "generate_code", lambda: FIXED_CODE)


def mock_client(settings, clock, **overrides) -> TestClient:
    app = create_app(dataclasses.replace(settings, **overrides), clock=clock)  # real MockSender
    return TestClient(app, headers={"X-API-Key": TEST_API_KEY})


def test_default_logs_masked_phone_and_request_id_but_not_code(settings, clock, fixed_code, caplog):
    c = mock_client(settings, clock)
    with caplog.at_level(logging.DEBUG):
        request_id = c.post("/otp/send", json={"phone": PHONE}).json()["request_id"]
    assert "+9665****5678" in caplog.text
    assert request_id in caplog.text
    assert FIXED_CODE not in caplog.text
    assert PHONE not in caplog.text


def test_code_not_logged_by_verify_either(settings, clock, fixed_code, caplog):
    c = mock_client(settings, clock)
    with caplog.at_level(logging.DEBUG):
        request_id = c.post("/otp/send", json={"phone": PHONE}).json()["request_id"]
        assert c.post("/otp/verify", json={"request_id": request_id, "code": FIXED_CODE}).status_code == 200
    assert FIXED_CODE not in caplog.text


def test_debug_flag_logs_code(settings, clock, fixed_code, caplog):
    with caplog.at_level(logging.DEBUG):
        c = mock_client(settings, clock, debug_log_codes=True)
        request_id = c.post("/otp/send", json={"phone": PHONE}).json()["request_id"]
    assert FIXED_CODE in caplog.text
    assert request_id in caplog.text
    assert PHONE not in caplog.text
    assert "plain OTP codes will be written to the logs" in caplog.text


def test_mock_sender_unit():
    assert MockSender().log_codes is False


# --- Production refusal ---


@pytest.mark.parametrize("env", ["production", "Production", " PRODUCTION "])
def test_refuses_mock_sender_in_production(settings, clock, env):
    with pytest.raises(ConfigError, match="mock SMS sender"):
        create_app(dataclasses.replace(settings, environment=env), clock=clock)


def test_refuses_explicit_mock_sender_in_production(settings, clock):
    with pytest.raises(ConfigError, match="ENV=production"):
        create_app(dataclasses.replace(settings, environment="production"),
                   clock=clock, sender=MockSender())


def test_production_allows_real_sender(settings, clock, sender):
    app = create_app(dataclasses.replace(settings, environment="production"),
                     clock=clock, sender=sender)
    assert TestClient(app).get("/health").status_code == 200


@pytest.mark.parametrize("env", ["development", "staging", "test"])
def test_non_production_allows_mock(settings, clock, env):
    create_app(dataclasses.replace(settings, environment=env), clock=clock)


# --- Environment parsing ---


@pytest.fixture
def base_env(monkeypatch):
    monkeypatch.setenv("OTP_HMAC_SECRET", TEST_SECRET)
    monkeypatch.setenv("OTP_API_KEY", TEST_API_KEY)
    monkeypatch.delenv("ENV", raising=False)
    monkeypatch.delenv("OTP_DEBUG_LOG_CODES", raising=False)
    return monkeypatch


def test_env_defaults(base_env):
    s = Settings.from_env()
    assert s.environment == "development"
    assert s.debug_log_codes is False
    assert not s.is_production


def test_env_production_and_debug(base_env):
    base_env.setenv("ENV", "production")
    base_env.setenv("OTP_DEBUG_LOG_CODES", "true")
    s = Settings.from_env()
    assert s.is_production
    assert s.debug_log_codes is True


def test_env_production_refuses_to_start(base_env, tmp_path):
    base_env.setenv("ENV", "production")
    base_env.setenv("OTP_DB_PATH", str(tmp_path / "p.db"))
    with pytest.raises(ConfigError, match="mock SMS sender"):
        create_app()


def test_env_invalid_debug_flag(base_env):
    base_env.setenv("OTP_DEBUG_LOG_CODES", "on")
    with pytest.raises(ConfigError, match="OTP_DEBUG_LOG_CODES"):
        Settings.from_env()
