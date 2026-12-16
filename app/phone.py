"""Saudi mobile number validation and normalization."""

from __future__ import annotations

import re

# Accepted input forms; all normalize to +9665XXXXXXXX.
# [0-9], not \d: \d also matches Arabic-Indic and other Unicode digits.
_LOCAL = re.compile(r"05([0-9]{8})")          # 05XXXXXXXX
_INTL_NO_PLUS = re.compile(r"9665([0-9]{8})")  # 9665XXXXXXXX
_E164 = re.compile(r"\+9665([0-9]{8})")       # +9665XXXXXXXX

PHONE_FORMAT_HELP = (
    "Phone must be a Saudi mobile number in one of these formats: "
    "+9665XXXXXXXX, 9665XXXXXXXX or 05XXXXXXXX (digits only, no spaces)."
)


def normalize_saudi_phone(value: str) -> str:
    """Return the number as +9665XXXXXXXX, or raise ValueError."""
    if not isinstance(value, str):
        raise ValueError(PHONE_FORMAT_HELP)
    for pattern in (_E164, _INTL_NO_PLUS, _LOCAL):
        match = pattern.fullmatch(value)
        if match:
            return f"+9665{match.group(1)}"
    raise ValueError(PHONE_FORMAT_HELP)


def mask_phone(phone: str) -> str:
    """+966512345678 -> +9665****5678 (for logs)."""
    return f"{phone[:5]}****{phone[-4:]}"
