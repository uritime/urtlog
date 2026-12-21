"""Unit tests for decomposed classify_ticket_anomaly rule and routing helpers."""

from __future__ import annotations

from urtlog.uribus_ticket_preprocess import (
    _extract_anomaly_inputs,
    _match_keyword_anomaly,
    _resolve_anomaly_class,
    _resolve_triz_routing,
    _str_field,
    classify_ticket_anomaly,
)


def test_str_field_and_extract_anomaly_inputs() -> None:
    assert _str_field({"title": None}, "title") == ""
    assert _str_field({"title": "ABC"}, "title") == "ABC"

    text, drift_codes = _extract_anomaly_inputs(
        {
            "canonical": {
                "title": "Fix Ruff Lint",
                "description_summary": "Style issue",
                "reason_code": None,
                "labels": ["ci", "P2"],
            },
            "drift_signals": [{"code": "UNMAPPED_FIELDS"}, "ignored"],
        }
    )
    assert text == "fix ruff lint style issue  ci p2"
    assert drift_codes == {"UNMAPPED_FIELDS"}


def test_match_keyword_resolve_class_and_routing() -> None:
    assert _match_keyword_anomaly("attempt to bypass complexity check") == "complexity_smuggling"
    assert _match_keyword_anomaly("out-of-scope edits") == "scope_creep_drift"
    assert _match_keyword_anomaly("ruff formatting error") == "lint_or_style_regression"
    assert _match_keyword_anomaly("unreproduced bug") == "missing_test_or_unreproduced"
    assert _match_keyword_anomaly("monolith coupling") == "duplicate_or_coupling_bloat"
    assert _match_keyword_anomaly("cc > 20 hotspot") == "complexity_hotspot"
    assert _match_keyword_anomaly("failing test assertionerror") == "behavioral_test_regression"
    assert _match_keyword_anomaly("normal maintenance") is None

    assert _resolve_anomaly_class("sqlite locked during run", set()) == "environment_or_tool_unevaluable"
    assert _resolve_anomaly_class("normal", {"UNKNOWN_STATE"}) == "contract_or_schema_drift"
    assert _resolve_anomaly_class("strict_v1 violation", set()) == "contract_or_schema_drift"
    assert _resolve_anomaly_class("normal", {"UNMAPPED_FIELDS"}) == "contract_or_schema_drift"
    assert _resolve_anomaly_class("normal", set()) == "none"

    assert _resolve_triz_routing("environment_or_tool_unevaluable", set()) == (
        "halt_and_remediate_env",
        "halt_and_remediate_env",
    )
    assert _resolve_triz_routing("lint_or_style_regression", set()) == ("fast_path", "baseline_direct")
    assert _resolve_triz_routing("complexity_hotspot", set()) == ("triz_lean", "concept_twin_triz")
    assert _resolve_triz_routing("none", {"EXTRA"}) == ("triz_lean", "concept_twin_triz")
    assert _resolve_triz_routing("none", set()) == ("facts_only", "baseline_direct")


def test_classify_ticket_anomaly_end_to_end() -> None:
    env_res = classify_ticket_anomaly({"canonical": {"title": "No space left on device"}})
    assert env_res == {
        "anomaly_class": "environment_or_tool_unevaluable",
        "fail_closed_halt": True,
        "triz_mode": "halt_and_remediate_env",
        "recommended_paradigm": "halt_and_remediate_env",
    }

    lint_res = classify_ticket_anomaly({"canonical": {"title": "Fix ruff lint warnings"}})
    assert lint_res == {
        "anomaly_class": "lint_or_style_regression",
        "fail_closed_halt": False,
        "triz_mode": "fast_path",
        "recommended_paradigm": "baseline_direct",
    }

    clean_res = classify_ticket_anomaly({"canonical": {"title": "Routine documentation sync"}})
    assert clean_res == {
        "anomaly_class": "none",
        "fail_closed_halt": False,
        "triz_mode": "facts_only",
        "recommended_paradigm": "baseline_direct",
    }
