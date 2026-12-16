"""OTP business rules: sending, rate limiting, verification."""

from __future__ import annotations

import math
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


@dataclass(frozen=True)
class SendResult:
    request_id: str
    expires_in: int


class OTPService:
    def __init__(self, settings: Settings, clock: Clock, sender: Sender) -> None:
        self.settings = settings
        self.clock = clock
        self.sender = sender

    def send(self, phone: str) -> SendResult:
        """`phone` must already be normalized to +9665XXXXXXXX."""
        s = self.settings
        now = self.clock()
        window_start = now - s.rate_limit_window_seconds

        code = security.generate_code()
        request_id = security.generate_request_id()
        code_hash = security.hash_code(s.hmac_secret, request_id, code)

        with write_transaction(s.db_path) as conn:
            recent = conn.execute(
                "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM otp_requests "
                "WHERE phone = ? AND created_at > ?",
                (phone, window_start),
            ).fetchone()
            if recent["n"] >= s.rate_limit_max_sends:
                retry_after = max(1, math.ceil(recent["oldest"] + s.rate_limit_window_seconds - now))
                raise RateLimited(retry_after, s.rate_limit_max_sends, s.rate_limit_window_seconds)

            # Only the newest code for a phone number can be used.
            conn.execute(
                "UPDATE otp_requests SET status = 'superseded' "
                "WHERE phone = ? AND status = 'pending'",
                (phone,),
            )
            conn.execute(
                "INSERT INTO otp_requests (id, phone, code_hash, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (request_id, phone, code_hash, now, now + s.code_ttl_seconds),
            )

        # Send after commit so the DB lock isn't held during (future) network I/O.
        self.sender.send(phone, code)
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
