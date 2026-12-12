"""Shared field validation for UriBus delivery and vocabulary modules."""

from __future__ import annotations

from typing import Any


def require_object(value: Any, required: set[str], optional: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional:
        raise ValueError(f"invalid {name} fields")
    return value
