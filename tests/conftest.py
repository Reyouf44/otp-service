from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

TEST_SECRET = "test-only-secret-not-for-production-0123456789"
TEST_API_KEY = "test-only-api-key-not-for-production-0123456789"
PHONE = "+966512345678"


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class CapturingSender:
    """Records sent codes so tests can read them (the API never returns them)."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []
        self.request_ids: list[str] = []

    def send(self, phone: str, code: str, request_id: str) -> None:
        self.sent.append((phone, code))
        self.request_ids.append(request_id)

    @property
    def last_code(self) -> str:
        return self.sent[-1][1]


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def sender() -> CapturingSender:
    return CapturingSender()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(hmac_secret=TEST_SECRET, api_key=TEST_API_KEY, db_path=str(tmp_path / "test.db"))


@pytest.fixture
def client(settings, clock, sender) -> TestClient:
    return TestClient(
        create_app(settings=settings, clock=clock, sender=sender),
        headers={"X-API-Key": TEST_API_KEY},
    )


@pytest.fixture
def send_otp(client, sender):
    """Send a code; returns (request_id, code)."""

    def _send(phone: str = PHONE) -> tuple[str, str]:
        resp = client.post("/otp/send", json={"phone": phone})
        assert resp.status_code == 201, resp.text
        return resp.json()["request_id"], sender.last_code

    return _send


def wrong_code(code: str) -> str:
    return f"{(int(code) + 1) % 1_000_000:06d}"
