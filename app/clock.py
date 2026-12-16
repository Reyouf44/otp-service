"""Injectable clock so tests can move time without sleeping."""

from __future__ import annotations

import time
from typing import Callable

Clock = Callable[[], float]  # returns Unix time in seconds


def system_clock() -> float:
    return time.time()
