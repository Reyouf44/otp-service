import os

import pytest

from app import security
from app.config import ConfigError, Settings
from app.main import create_app
from tests.conftest import TEST_API_KEY, wrong_code


def test_verify_uses_constant_time_compare(client, send_otp, monkeypatch):
    calls = []
    real = security.hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(security.hmac, "compare_digest", spy)

    request_id, code = send_otp()
    client.post("/otp/verify", json={"request_id": request_id, "code": wrong_code(code)})
    client.post("/otp/verify", json={"request_id": request_id, "code": code})
    assert len(calls) == 2


def test_hash_depends_on_secret_request_id_and_code():
    base = security.hash_code("s" * 32, "req-1", "123456")
    assert base == security.hash_code("s" * 32, "req-1", "123456")
    assert base != security.hash_code("t" * 32, "req-1", "123456")
    assert base != security.hash_code("s" * 32, "req-2", "123456")
    assert base != security.hash_code("s" * 32, "req-1", "123457")


def test_generated_codes_keep_leading_zeros(monkeypatch):
    monkeypatch.setattr(security.secrets, "randbelow", lambda n: 42)
    assert security.generate_code() == "000042"


def test_app_refuses_to_start_without_secret(monkeypatch):
    monkeypatch.delenv("OTP_HMAC_SECRET", raising=False)
    monkeypatch.setenv("OTP_API_KEY", TEST_API_KEY)
    with pytest.raises(ConfigError, match="OTP_HMAC_SECRET"):
        create_app()


def test_short_secret_rejected():
    with pytest.raises(ConfigError, match="at least 32"):
        Settings(hmac_secret="too-short", api_key=TEST_API_KEY)


def test_secret_read_from_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("OTP_HMAC_SECRET", "x" * 40)
    monkeypatch.setenv("OTP_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("OTP_DB_PATH", str(tmp_path / "env.db"))
    s = Settings.from_env()
    assert s.hmac_secret == "x" * 40
    assert s.db_path == str(tmp_path / "env.db")


def test_codes_from_different_secrets_do_not_verify(tmp_path, clock, sender):
    """A DB written under one secret can't be verified under another."""
    from fastapi.testclient import TestClient

    db = str(tmp_path / "shared.db")
    headers = {"X-API-Key": TEST_API_KEY}
    app_a = TestClient(
        create_app(Settings("a" * 32, TEST_API_KEY, db_path=db), clock=clock, sender=sender),
        headers=headers,
    )
    app_b = TestClient(
        create_app(Settings("b" * 32, TEST_API_KEY, db_path=db), clock=clock, sender=sender),
        headers=headers,
    )
    request_id = app_a.post("/otp/send", json={"phone": "+966512345678"}).json()["request_id"]
    resp = app_b.post("/otp/verify", json={"request_id": request_id, "code": sender.last_code})
    assert resp.status_code == 400


def test_concurrent_wrong_attempts_cannot_exceed_limit(client, send_otp):
    """Parallel wrong guesses must still lock after exactly 5."""
    from concurrent.futures import ThreadPoolExecutor

    request_id, code = send_otp()
    bad = wrong_code(code)
    with ThreadPoolExecutor(max_workers=10) as pool:
        statuses = list(pool.map(
            lambda _: client.post("/otp/verify", json={"request_id": request_id, "code": bad}).status_code,
            range(20),
        ))
    assert statuses.count(400) == 4
    assert statuses.count(423) == 16
    assert client.post("/otp/verify", json={"request_id": request_id, "code": code}).status_code == 423


def test_concurrent_sends_respect_rate_limit(client):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=10) as pool:
        statuses = list(pool.map(
            lambda _: client.post("/otp/send", json={"phone": "+966512345678"}).status_code,
            range(10),
        ))
    assert statuses.count(201) == 3
    assert statuses.count(429) == 7


def test_no_secret_committed_in_env_example():
    root = os.path.dirname(os.path.dirname(__file__))
    with open(os.path.join(root, ".env.example"), encoding="utf-8") as f:
        assert "replace-me" in f.read()
