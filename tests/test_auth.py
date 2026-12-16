"""X-API-Key protection on /otp/send and /otp/verify."""

import pytest
from fastapi.testclient import TestClient

import app.main as app_main
from app.config import ConfigError, Settings
from tests.conftest import PHONE, TEST_API_KEY, TEST_SECRET, wrong_code


@pytest.fixture
def anon(client) -> TestClient:
    """Same app as `client`, but without the API key header."""
    return TestClient(client.app)


def assert_unauthorized(resp):
    assert resp.status_code == 401
    err = resp.json()["error"]
    assert err["code"] == "UNAUTHORIZED"
    assert "X-API-Key" in err["message"]


def test_send_requires_key(anon, sender):
    assert_unauthorized(anon.post("/otp/send", json={"phone": PHONE}))
    assert sender.sent == []


def test_verify_requires_key(anon, send_otp):
    request_id, code = send_otp()
    assert_unauthorized(anon.post("/otp/verify", json={"request_id": request_id, "code": code}))


@pytest.mark.parametrize(
    "key",
    ["", "wrong", TEST_API_KEY[:-1], TEST_API_KEY + "x", TEST_API_KEY.upper(), " " + TEST_API_KEY],
)
def test_wrong_key_rejected(anon, key):
    resp = anon.post("/otp/send", json={"phone": PHONE}, headers={"X-API-Key": key})
    assert_unauthorized(resp)


def test_non_ascii_key_rejected_not_500(anon):
    resp = anon.post("/otp/send", json={"phone": PHONE}, headers={"X-API-Key": "مفتاح".encode()})
    assert_unauthorized(resp)


def test_auth_checked_before_body_validation(anon):
    """Unauthenticated callers learn nothing about validation rules."""
    assert_unauthorized(anon.post("/otp/send", json={"phone": "not-a-phone"}))
    assert_unauthorized(anon.post("/otp/verify", json={}))


def test_unauthenticated_verify_does_not_use_an_attempt(client, anon, send_otp):
    request_id, code = send_otp()
    for _ in range(5):
        anon.post("/otp/verify", json={"request_id": request_id, "code": wrong_code(code)})
    assert client.post("/otp/verify", json={"request_id": request_id, "code": code}).status_code == 200


def test_correct_key_accepted(client):
    assert client.post("/otp/send", json={"phone": PHONE}).status_code == 201


def test_health_does_not_require_key(anon):
    assert anon.get("/health").status_code == 200


def test_key_compared_in_constant_time(client, monkeypatch):
    calls = []
    real = app_main.secrets.compare_digest
    monkeypatch.setattr(
        app_main.secrets, "compare_digest", lambda a, b: calls.append(1) or real(a, b)
    )
    client.post("/otp/send", json={"phone": PHONE})
    assert calls == [1]


# --- Startup refusal ---


def test_refuses_to_start_without_api_key(monkeypatch):
    monkeypatch.setenv("OTP_HMAC_SECRET", TEST_SECRET)
    monkeypatch.delenv("OTP_API_KEY", raising=False)
    with pytest.raises(ConfigError, match="OTP_API_KEY is not set"):
        app_main.create_app()


def test_refuses_short_api_key():
    with pytest.raises(ConfigError, match="OTP_API_KEY must be set to at least 32"):
        Settings(hmac_secret=TEST_SECRET, api_key="x" * 31)


def test_refuses_api_key_equal_to_hmac_secret():
    with pytest.raises(ConfigError, match="must be different"):
        Settings(hmac_secret=TEST_SECRET, api_key=TEST_SECRET)


# --- OpenAPI ---


def test_openapi_declares_api_key_security(client):
    spec = client.get("/openapi.json").json()
    schemes = spec["components"]["securitySchemes"]
    assert schemes["APIKeyHeader"] == {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-Key",
        "description": "API key for this service (server-side value: OTP_API_KEY).",
    }
    assert spec["paths"]["/otp/send"]["post"]["security"] == [{"APIKeyHeader": []}]
    assert spec["paths"]["/otp/verify"]["post"]["security"] == [{"APIKeyHeader": []}]
    assert "security" not in spec["paths"]["/health"]["get"]
