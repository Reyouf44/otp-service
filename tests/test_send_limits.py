"""Per-IP and global send limits, and which client IP is trusted."""

from __future__ import annotations

import dataclasses
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import ConfigError, Settings
from app.db import init_db
from app.main import create_app
from tests.conftest import TEST_API_KEY, TEST_SECRET

ROOT = Path(__file__).resolve().parent.parent


def phone(i: int) -> str:
    return f"+9665{i:08d}"


@pytest.fixture
def make_app(settings, clock, sender):
    def _make(**overrides):
        return create_app(dataclasses.replace(settings, **overrides), clock=clock, sender=sender)
    return _make


def client_for(app, ip: str = "198.51.100.1") -> TestClient:
    return TestClient(app, client=(ip, 50000), headers={"X-API-Key": TEST_API_KEY})


def send(c: TestClient, i: int, **kwargs):
    return c.post("/otp/send", json={"phone": phone(i)}, **kwargs)


def assert_limited(resp, scope: str, retry_after: int | None = None):
    assert resp.status_code == 429, resp.text
    err = resp.json()["error"]
    assert err["code"] == "RATE_LIMITED"
    assert err["limit_scope"] == scope
    assert resp.headers["Retry-After"] == str(err["retry_after_seconds"])
    assert f"Try again in {err['retry_after_seconds']} seconds" in err["message"]
    if retry_after is not None:
        assert err["retry_after_seconds"] == retry_after


# --- Per-IP limit ---


def test_ip_limit_blocks_11th_send_across_different_phones(make_app, clock, sender):
    c = client_for(make_app())
    for i in range(10):
        assert send(c, i).status_code == 201
        clock.advance(10)
    resp = send(c, 99)
    # First send at t=0, now t=100: a slot frees at t=600.
    assert_limited(resp, "ip", retry_after=500)
    assert "your IP address (max 10 per 10 minutes)" in resp.json()["error"]["message"]
    assert len(sender.sent) == 10


def test_ip_limit_is_per_ip(make_app):
    app = make_app()
    a, b = client_for(app, "198.51.100.1"), client_for(app, "198.51.100.2")
    for i in range(10):
        send(a, i)
    assert_limited(send(a, 50), "ip")
    assert send(b, 50).status_code == 201


def test_ip_limit_window_slides(make_app, clock):
    c = client_for(make_app())
    for i in range(10):
        send(c, i)
    clock.advance(599)
    assert_limited(send(c, 50), "ip", retry_after=1)
    clock.advance(1)
    assert send(c, 50).status_code == 201


def test_phone_limit_reported_before_ip_limit(make_app):
    c = client_for(make_app(ip_rate_limit_max_sends=3))
    for _ in range(3):
        send(c, 1)
    assert_limited(send(c, 1), "phone")
    assert_limited(send(c, 2), "ip")


def test_ip_limit_configurable(make_app, clock):
    c = client_for(make_app(ip_rate_limit_max_sends=2, ip_rate_limit_window_seconds=30))
    send(c, 1)
    send(c, 2)
    resp = send(c, 3)
    assert_limited(resp, "ip", retry_after=30)
    assert "(max 2 per 30 seconds)" in resp.json()["error"]["message"]
    clock.advance(30)
    assert send(c, 3).status_code == 201


# --- Global limit ---


def test_global_limit_across_ips(make_app, clock):
    app = make_app(global_rate_limit_max_sends=5)
    for i in range(5):
        assert send(client_for(app, f"198.51.100.{i}"), i).status_code == 201
        clock.advance(1)
    resp = send(client_for(app, "198.51.100.200"), 99)
    # First send at t=0, window 60s, now t=5.
    assert_limited(resp, "global", retry_after=55)
    assert "across all callers (max 5 per 1 minute)" in resp.json()["error"]["message"]
    clock.advance(55)
    assert send(client_for(app, "198.51.100.200"), 99).status_code == 201


def test_global_default_is_100_per_minute(make_app, clock):
    app = make_app()
    for i in range(100):
        assert send(client_for(app, f"10.0.{i // 10}.{i % 10}"), i).status_code == 201
    assert_limited(send(client_for(app, "10.9.9.9"), 500), "global", retry_after=60)


def test_rejected_sends_are_not_counted(make_app, clock, sender):
    """A flood of rejected requests must not push the window further out."""
    c = client_for(make_app(ip_rate_limit_max_sends=2))
    send(c, 1)
    send(c, 2)
    for i in range(20):
        assert send(c, 10 + i).status_code == 429
    clock.advance(600)
    assert send(c, 50).status_code == 201
    assert len(sender.sent) == 3


def test_retry_after_correct_when_limit_lowered(settings, clock, sender, tmp_path):
    """If more sends than the new max are in the window, wait for enough to expire."""
    db = str(tmp_path / "shared.db")
    high = client_for(create_app(
        dataclasses.replace(settings, db_path=db, ip_rate_limit_max_sends=10),
        clock=clock, sender=sender))
    for i in range(5):  # sends at t=0..4
        send(high, i)
        clock.advance(1)
    low = client_for(create_app(
        dataclasses.replace(settings, db_path=db, ip_rate_limit_max_sends=3),
        clock=clock, sender=sender))
    # now t=5; 3rd most recent send was at t=2 -> frees at t=602.
    assert_limited(send(low, 50), "ip", retry_after=597)


# --- Which IP is trusted ---


def test_forwarded_for_ignored_by_default(make_app):
    c = client_for(make_app())
    for i in range(10):
        send(c, i, headers={"X-Forwarded-For": f"203.0.113.{i}"})
    assert_limited(send(c, 50, headers={"X-Forwarded-For": "203.0.113.200"}), "ip")


def test_forwarded_for_used_when_proxy_trusted(make_app):
    c = client_for(make_app(trust_proxy=True), "10.0.0.1")  # the proxy
    for i in range(15):
        resp = send(c, i, headers={"X-Forwarded-For": f"203.0.113.{i}"})
        assert resp.status_code == 201


def test_trusted_proxy_uses_rightmost_entry_not_client_supplied_ones(make_app):
    """Client sends a fake XFF; the proxy appends the real address on the right."""
    c = client_for(make_app(trust_proxy=True), "10.0.0.1")
    for i in range(10):
        send(c, i, headers={"X-Forwarded-For": f"1.2.3.{i}, 203.0.113.7"})
    assert_limited(send(c, 50, headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.7"}), "ip")


def test_trusted_proxy_handles_repeated_header(make_app, settings):
    c = client_for(make_app(trust_proxy=True), "10.0.0.1")
    send(c, 1, headers=[("X-Forwarded-For", "1.2.3.4"), ("X-Forwarded-For", "203.0.113.7")])
    assert stored_ips(settings.db_path) == ["203.0.113.7"]


@pytest.mark.parametrize("xff", ["", "garbage", "203.0.113.7, not-an-ip", " , "])
def test_trusted_proxy_falls_back_to_peer_on_bad_header(make_app, settings, xff):
    c = client_for(make_app(trust_proxy=True), "10.0.0.1")
    send(c, 1, headers={"X-Forwarded-For": xff})
    assert stored_ips(settings.db_path) == ["10.0.0.1"]


def test_ipv6_is_normalized(make_app, settings):
    c = client_for(make_app(trust_proxy=True), "10.0.0.1")
    send(c, 1, headers={"X-Forwarded-For": "2001:DB8:0:0::1"})
    send(c, 2, headers={"X-Forwarded-For": "2001:db8::1"})
    assert stored_ips(settings.db_path) == ["2001:db8::1", "2001:db8::1"]


def test_dockerfile_disables_uvicorn_proxy_headers():
    """Uvicorn would otherwise trust X-Forwarded-For from 127.0.0.1 on its own."""
    cmd = [l for l in (ROOT / "Dockerfile").read_text().splitlines() if l.startswith("CMD")]
    assert len(cmd) == 1 and '"--no-proxy-headers"' in cmd[0]


def stored_ips(db_path: str) -> list[str]:
    conn = sqlite3.connect(db_path)
    try:
        return [r[0] for r in conn.execute("SELECT client_ip FROM otp_requests ORDER BY rowid")]
    finally:
        conn.close()


# --- Storage migration ---


def test_old_database_gets_client_ip_column(tmp_path):
    db = str(tmp_path / "old.db")
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE otp_requests (id TEXT PRIMARY KEY, phone TEXT NOT NULL, "
        "code_hash TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, "
        "attempts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending')"
    )
    conn.execute("INSERT INTO otp_requests (id, phone, code_hash, created_at, expires_at) "
                 "VALUES ('old', '+966512345678', 'h', 1, 2)")
    conn.commit()
    conn.close()

    init_db(db)
    init_db(db)  # idempotent

    conn = sqlite3.connect(db)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(otp_requests)")]
    rows = conn.execute("SELECT id, client_ip FROM otp_requests").fetchall()
    conn.close()
    assert "client_ip" in cols
    assert rows == [("old", None)]


# --- Configuration from environment ---

ENV_VARS = [
    "OTP_PHONE_RATE_LIMIT_MAX", "OTP_PHONE_RATE_LIMIT_WINDOW_SECONDS",
    "OTP_IP_RATE_LIMIT_MAX", "OTP_IP_RATE_LIMIT_WINDOW_SECONDS",
    "OTP_GLOBAL_RATE_LIMIT_MAX", "OTP_GLOBAL_RATE_LIMIT_WINDOW_SECONDS", "OTP_TRUST_PROXY",
]


@pytest.fixture
def base_env(monkeypatch):
    monkeypatch.setenv("OTP_HMAC_SECRET", TEST_SECRET)
    monkeypatch.setenv("OTP_API_KEY", TEST_API_KEY)
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_env_defaults(base_env):
    s = Settings.from_env()
    assert (s.rate_limit_max_sends, s.rate_limit_window_seconds) == (3, 600)
    assert (s.ip_rate_limit_max_sends, s.ip_rate_limit_window_seconds) == (10, 600)
    assert (s.global_rate_limit_max_sends, s.global_rate_limit_window_seconds) == (100, 60)
    assert s.trust_proxy is False


def test_env_overrides(base_env):
    values = dict(zip(ENV_VARS, ["4", "120", "20", "300", "500", "30", "TRUE"]))
    for k, v in values.items():
        base_env.setenv(k, v)
    s = Settings.from_env()
    assert (s.rate_limit_max_sends, s.rate_limit_window_seconds) == (4, 120)
    assert (s.ip_rate_limit_max_sends, s.ip_rate_limit_window_seconds) == (20, 300)
    assert (s.global_rate_limit_max_sends, s.global_rate_limit_window_seconds) == (500, 30)
    assert s.trust_proxy is True


@pytest.mark.parametrize("name,value,match", [
    ("OTP_IP_RATE_LIMIT_MAX", "ten", "whole number"),
    ("OTP_GLOBAL_RATE_LIMIT_MAX", "0", "greater than 0"),
    ("OTP_PHONE_RATE_LIMIT_WINDOW_SECONDS", "-5", "greater than 0"),
    ("OTP_TRUST_PROXY", "yes", "'true' or 'false'"),
])
def test_env_invalid_values_refuse_to_start(base_env, name, value, match):
    base_env.setenv(name, value)
    with pytest.raises(ConfigError, match=name):
        Settings.from_env()
    with pytest.raises(ConfigError, match=match):
        Settings.from_env()


def test_openapi_documents_all_limit_scopes(client):
    spec = client.get("/openapi.json").json()
    examples = spec["paths"]["/otp/send"]["post"]["responses"]["429"]["content"][
        "application/json"]["examples"]
    assert {e["value"]["error"]["limit_scope"] for e in examples.values()} == {
        "phone", "ip", "global"}
