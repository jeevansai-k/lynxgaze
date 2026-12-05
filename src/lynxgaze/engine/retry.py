"""Exponential backoff with jitter.

Delays grow as ``base * 2**(attempt - 1)``, capped at ``cap``. "Equal jitter"
keeps at least half of each delay and randomizes the rest, so retries from many
scans do not hit a site at the same moment.
"""

from __future__ import annotations

import random
from collections.abc import Callable

DEFAULT_CAP_SECONDS = 60.0


def backoff_delay(
    attempt: int,
    base: float,
    *,
    cap: float = DEFAULT_CAP_SECONDS,
    rand: Callable[[], float] = random.random,
) -> float:
    """Delay before retry number ``attempt`` (1 = first retry)."""
    if attempt < 1:
        raise ValueError("attempt starts at 1")
    if base <= 0:
        return 0.0
    full = min(cap, base * 2.0 ** (attempt - 1))
    return full / 2 + rand() * (full / 2)
