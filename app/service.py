"""OTP business rules: sending, rate limiting, verification."""

from __future__ import annotations

import math
import sqlite3
from dataclasses import dataclass

from app import security
from app.clock import Clock
from app.config import Settings
from app.db import write_transaction
from app.errors import (
    InvalidCode,
    OTPAlreadyUsed,
    OTPError,
    OTPExpired,
    OTPLocked,
    OTPSuperseded,
    RateLimited,
    RequestNotFound,
)
from app.sender import Sender


def _retry_after(
    conn: sqlite3.Connection,
    where: str,
    params: tuple,
    max_sends: int,
    window_seconds: int,
    now: float,
) -> int | None:
    """Seconds until one more send fits in the sliding window, or None if it fits now.

    `where` is one of the fixed SQL fragments in OTPService.send, never user input.
    """
    rows = conn.execute(
        f"SELECT created_at FROM otp_requests WHERE {where} AND created_at > ? "
        "ORDER BY created_at DESC LIMIT ?",
        (*params, now - window_seconds, max_sends),
    ).fetchall()
    if len(rows) < max_sends:
        return None
    # Another send fits once the max_sends-th most recent one leaves the window.
    return max(1, math.ceil(rows[-1]["created_at"] + window_seconds - now))


@dataclass(frozen=True)
class SendResult:
    request_id: str
    expires_in: int


class OTPService:
    def __init__(self, settings: Settings, clock: Clock, sender: Sender) -> None:
        self.settings = settings
        self.clock = clock
        self.sender = sender

    def send(self, phone: str, client_ip: str) -> SendResult:
        """`phone` must already be normalized to +9665XXXXXXXX."""
        s = self.settings
        now = self.clock()
        limits = (
            ("phone", "phone = ?", (phone,), s.rate_limit_max_sends, s.rate_limit_window_seconds),
            ("ip", "client_ip = ?", (client_ip,),
             s.ip_rate_limit_max_sends, s.ip_rate_limit_window_seconds),
            ("global", "1 = 1", (),
             s.global_rate_limit_max_sends, s.global_rate_limit_window_seconds),
        )

        code = security.generate_code()
        request_id = security.generate_request_id()
        code_hash = security.hash_code(s.hmac_secret, request_id, code)

        with write_transaction(s.db_path) as conn:
            # Most specific first, so callers see the limit they can act on.
            for scope, where, params, max_sends, window in limits:
                retry_after = _retry_after(conn, where, params, max_sends, window, now)
                if retry_after is not None:
                    raise RateLimited(scope, retry_after, max_sends, window)

            # Only the newest code for a phone number can be used.
            conn.execute(
                "UPDATE otp_requests SET status = 'superseded' "
                "WHERE phone = ? AND status = 'pending'",
                (phone,),
            )
            conn.execute(
                "INSERT INTO otp_requests "
                "(id, phone, code_hash, created_at, expires_at, client_ip) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (request_id, phone, code_hash, now, now + s.code_ttl_seconds, client_ip),
            )

        # Send after commit so the DB lock isn't held during (future) network I/O.
        self.sender.send(phone, code, request_id)
        return SendResult(request_id=request_id, expires_in=s.code_ttl_seconds)

    def verify(self, request_id: str, code: str) -> None:
        """Return normally on success; raise an OTPError otherwise."""
        s = self.settings
        now = self.clock()
        failure: OTPError | None = None

        # Commit the attempt counter even when verification fails, so the
        # error is raised only after the transaction closes.
        with write_transaction(s.db_path) as conn:
            row = conn.execute(
                "SELECT code_hash, expires_at, attempts, status FROM otp_requests WHERE id = ?",
                (request_id,),
            ).fetchone()

            if row is None:
                failure = RequestNotFound()
            elif row["status"] == "verified":
                failure = OTPAlreadyUsed()
            elif row["status"] == "locked":
                failure = OTPLocked()
            elif row["status"] == "superseded":
                failure = OTPSuperseded()
            elif now >= row["expires_at"]:
                failure = OTPExpired()
            else:
                candidate = security.hash_code(s.hmac_secret, request_id, code)
                if security.codes_match(row["code_hash"], candidate):
                    conn.execute(
                        "UPDATE otp_requests SET status = 'verified' WHERE id = ?", (request_id,)
                    )
                else:
                    attempts = row["attempts"] + 1
                    locked = attempts >= s.max_attempts
                    conn.execute(
                        "UPDATE otp_requests SET attempts = ?, status = ? WHERE id = ?",
                        (attempts, "locked" if locked else "pending", request_id),
                    )
                    failure = OTPLocked() if locked else InvalidCode(s.max_attempts - attempts)

        if failure is not None:
            raise failure
