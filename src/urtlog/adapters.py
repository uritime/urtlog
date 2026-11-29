# wellmanifest: facade
"""Compatibility facade re-exporting `ingest_adapters`, `polyglot_catalog`, and `shs_twinpilot`."""
from __future__ import annotations

from .ingest_adapters import (
    _SAFE_SEG_RE,
    _reflex_source_line,
    _slug,
    _stable_id,
    _ts_to_us,
    adapt_diagit_findings,
    adapt_heyasa_urievents_sqlite,
    adapt_monag_snapshot,
    adapt_reflex_analysis,
    adapt_willman_events_sqlite,
)
from .polyglot_catalog import (
    PolyglotUriCatalog,
    ResolvedCapability,
    _normalize_effects,
    _paxlet_effects_from_permissions,
)
from .shs_twinpilot import adapt_shs_incidents, adapt_twinpilot_observations

__all__ = [
    "PolyglotUriCatalog",
    "ResolvedCapability",
    "adapt_diagit_findings",
    "adapt_heyasa_urievents_sqlite",
    "adapt_monag_snapshot",
    "adapt_reflex_analysis",
    "adapt_shs_incidents",
    "adapt_twinpilot_observations",
    "adapt_willman_events_sqlite",
]
