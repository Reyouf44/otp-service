"""SMS senders. Only a mock exists for now."""

from __future__ import annotations

import logging
from typing import Protocol

from app.phone import mask_phone

logger = logging.getLogger("otp.sender")


class Sender(Protocol):
    def send(self, phone: str, code: str, request_id: str) -> None: ...


class MockSender:
    """Pretends to send an SMS. Development only: refused when ENV=production.

    Logs the masked phone and request ID. The code itself is logged only when
    log_codes is True (OTP_DEBUG_LOG_CODES=true), for local testing.
    """

    def __init__(self, log_codes: bool = False) -> None:
        self.log_codes = log_codes

    def send(self, phone: str, code: str, request_id: str) -> None:
        if self.log_codes:
            logger.warning(
                "[MOCK SMS] to %s (request_id=%s): code %s [OTP_DEBUG_LOG_CODES=true]",
                mask_phone(phone), request_id, code,
            )
        else:
            logger.warning("[MOCK SMS] code sent to %s (request_id=%s)", mask_phone(phone), request_id)
