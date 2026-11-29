# wellmanifest: facade
"""Compatibility facade re-exporting SHS and TwinPilot observation adapters."""
from __future__ import annotations

from .shs_adapter import (
    _normalize_shs_incident,
    _normalize_shs_watchdog,
    _redact_target,
    adapt_shs_incidents,
)
from .twinpilot_adapter import _convert_tp_refs, adapt_twinpilot_observations

__all__ = [
    "_convert_tp_refs",
    "_normalize_shs_incident",
    "_normalize_shs_watchdog",
    "_redact_target",
    "adapt_shs_incidents",
    "adapt_twinpilot_observations",
]
