"""Small shared value coercions used by policy and bridge modules."""

from __future__ import annotations

from typing import Any


def as_number(value: Any) -> float | None:
    """Return a finite-ish numeric coercion, or None for bools and non-numbers."""
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def positive_int(value: Any, code: str, error: type[Exception]) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise error(code, repr(value))
    return value
