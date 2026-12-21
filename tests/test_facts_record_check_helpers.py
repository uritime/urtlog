"""Unit tests for decomposed _record_check helper functions."""

from __future__ import annotations

from pathlib import Path

import pytest

from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime, parse_utc_us
from urtlog.facts import (
    _attach_active_check_advice,
    _compute_check_transition_and_episode,
    _record_check,
    _valid_repo_slug,
    _validate_check_evidence,
    _validate_check_identity,
)
from urtlog.store import UrtLogStore


def _sample_event(**overrides: object) -> dict[str, object]:
    ev: dict[str, object] = {
        "event_type": "check.fact",
        "operation": "ops.snapshot",
        "repository": "semcod/monag",
        "failure_code": "empty",
        "evidence_digest": "a" * 64,
        "source_event_id": "reading-1",
        "occurred_at": "2026-11-23T19:00:01Z",
        "outcome": "failure",
    }
    ev.update(overrides)
    return ev


def test_valid_repo_identity_and_evidence_helpers() -> None:
    assert _valid_repo_slug("semcod/monag") is True
    assert _valid_repo_slug(123) is False
    assert _valid_repo_slug("onlyone") is False
    assert _valid_repo_slug("bad space/monag") is False

    assert _validate_check_identity(_sample_event()) == (
        "ops.snapshot",
        "empty",
        "semcod/monag",
        "repository",
    )
    assert _validate_check_identity(_sample_event(operation="dev.lint", task_id="pkg-a"))[0] == "dev.lint"

    for bad_fields in (
        {"operation": "bad.prefix"},
        {"repository": "noslash"},
        {"failure_code": "bad code!"},
    ):
        with pytest.raises(ValueError, match="incomplete check.fact"):
            _validate_check_identity(_sample_event(**bad_fields))

    sid, dig, st, at_us = _validate_check_evidence(_sample_event(outcome="success"))
    assert (sid, dig, st) == ("reading-1", "a" * 64, "succeeded")
    assert at_us == parse_utc_us("2026-11-23T19:00:01Z")

    for bad_ev in (
        {"evidence_digest": "xyz"},
        {"outcome": "unknown"},
        {"source_event_id": ""},
        {"occurred_at": ""},
    ):
        with pytest.raises(ValueError, match="incomplete check.fact"):
            _validate_check_evidence(_sample_event(**bad_ev))


def test_transition_episode_and_advice_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    at_us = parse_utc_us("2026-11-23T19:00:10Z")
    assert _compute_check_transition_and_episode(None, "failed", at_us, "fact-1") == ("opened", "fact-1", False)

    latest = UrtEventRecord(
        event_id="fact-1",
        kind="log",
        source="reflex-check",
        urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse("check://reflex/ops.snapshot/empty"),
        status="failed",
        actor="subactor/reflex",
        metadata={"episode": "fact-1"},
    )
    with pytest.raises(ValueError, match="conflicting check outcomes"):
        _compute_check_transition_and_episode(latest, "succeeded", at_us, "fact-2")

    assert _compute_check_transition_and_episode(latest, "failed", at_us - 1, "fact-2") == ("historical", None, True)
    assert _compute_check_transition_and_episode(latest, "failed", at_us + 1, "fact-2") == (
        "repeat",
        "fact-1",
        False,
    )

    with UrtLogStore(tmp_path / "store1") as store:
        res_queued: dict[str, object] = {"episode": "ep-1"}
        _attach_active_check_advice(store, "scope-1", res_queued, None)
        assert res_queued["advice"] == "queued"

        advice_rec = UrtEventRecord(
            event_id="fact-advice-ep-1",
            kind="log",
            source="oqllm-advice",
            urt=UrtTime(at_us=at_us),
            uri=OperationUri.parse("check://advice/ep-1"),
            status="succeeded",
            actor="oqllm",
            metadata={"choice": "RETRY"},
        )
        store.append(advice_rec)
        res_recorded: dict[str, object] = {"episode": "ep-1"}
        _attach_active_check_advice(store, "scope-1", res_recorded, None)
        assert res_recorded["advice"] == "recorded"
        assert res_recorded["choice"] == "RETRY"

        monkeypatch.setattr("urtlog.facts._advise_active", lambda s, sc, ep, p: {"advice": "advised", "choice": "FIX"})
        res_post: dict[str, object] = {"episode": "ep-1"}
        _attach_active_check_advice(store, "scope-1", res_post, lambda *_a: {})
        assert res_post == {"episode": "ep-1", "advice": "advised", "choice": "FIX"}

    with UrtLogStore(tmp_path / "store2") as store:
        res, inserted = _record_check(store, _sample_event(failure_category="infra"), "ops", None)
        assert inserted is True
        assert res["transition"] == "opened"
        assert res["advice"] == "queued"
        replay, inserted_replay = _record_check(store, _sample_event(failure_category="infra"), "ops", None)
        assert inserted_replay is False
        assert replay["replay"] is True
