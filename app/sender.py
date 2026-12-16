"""SMS senders. Only a mock exists for now."""

from __future__ import annotations

import logging
from typing import Protocol

from app.phone import mask_phone

logger = logging.getLogger("otp.sender")


class Sender(Protocol):
    def send(self, phone: str, code: str) -> None: ...


class MockSender:
    """Logs the code instead of sending an SMS.

    This is the only place the plain code ever appears. Development use only.
    """

    def send(self, phone: str, code: str) -> None:
        logger.warning("[MOCK SMS] to %s: your verification code is %s", mask_phone(phone), code)
