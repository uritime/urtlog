"""Standards decisions from wellman advice, recorded in URTLog (ticket-004)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from urtlog import standards
from urtlog.registry import UnifiedRegistry
from urtlog.security import AccessContext
from urtlog.store import UrtLogStore

ADVICE = {
    "schema": "wellman.advice/v1", "root": "/repo/demo", "summary": {"settle": 1, "owner-review": 1},
    "actions": [
        {"id": "ticket-001--done", "kind": "lease", "subject": "ticket-001", "decision": "settle",
         "standard": "wellmanifest/new-project", "rule": "verified terminal settlement", "evidence": {"phase": "claimed"},
         "next_step": "python3 -I -B .governance/terminal_lease_release.py --settle-verified --ticket ticket-001 --apply"},
        {"id": "ticket-002--data", "kind": "lease", "subject": "ticket-002", "decision": "owner-review",
         "standard": "wellmanifest/worktrees", "rule": "preserve unclassified data", "evidence": {"unclassified": [".env"]}},
    ],
}


def _runner(advice=ADVICE, returncode=0):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, returncode, json.dumps(advice), "")
    return run, calls


def test_wellman_advice_is_requested_with_the_model_path_off(tmp_path):
    run, calls = _runner()
    assert standards.run_wellman_advise(tmp_path, wellman="wm", runner=run)["summary"]["settle"] == 1
    assert calls[0] == ["wm", "advise", "--root", str(tmp_path), "--json", "--llm", "off"]


@pytest.mark.parametrize(("advice", "rc", "error"), [({"schema": "other/v1", "actions": []}, 0, ValueError),
                                                    (ADVICE, 2, RuntimeError)])
def test_unsupported_or_failed_advice_is_rejected(tmp_path, advice, rc, error):
    run, _ = _runner(advice, rc)
    with pytest.raises(error):
        standards.run_wellman_advise(tmp_path, runner=run)


def _d1(probabilities):
    seen = []

    def post(origin, path, payload, timeout):
        seen.append((origin, path, payload))
        if isinstance(probabilities, Exception):
            raise probabilities
        return {"probabilities": {"standards_review": probabilities}}
    return post, seen


def test_d1_chooses_only_among_standard_options_and_abstentions():
    post, seen = _d1({"preserve_for_owner": 0.8, "archive_then_settle": 0.1, "NO_MATCH": 0.05,
                      "CLARIFY": 0.03, "PLAN_REQUIRED": 0.02})
    result = standards.d1_review(ADVICE["actions"][1], post_json=post)
    assert result["status"] == "proposed" and result["selected_option"] == "preserve_for_owner"
    assert result["advisory_only"] is True
    origin, path, payload = seen[0]
    assert (origin, path) == ("http://127.0.0.1:11437", "/v1/decide")
    assert set(payload["questions"][0]["options"]) == {"preserve_for_owner", "archive_then_settle", "NO_MATCH",
                                                       "CLARIFY", "PLAN_REQUIRED"}


def test_d1_abstention_tie_and_failure_never_decide():
    post, _ = _d1({"preserve_for_owner": 0.1, "archive_then_settle": 0.1, "NO_MATCH": 0.1,
                   "CLARIFY": 0.6, "PLAN_REQUIRED": 0.1})
    assert standards.d1_review(ADVICE["actions"][1], post_json=post)["status"] == "abstained"
    post, _ = _d1({"preserve_for_owner": 0.4, "archive_then_settle": 0.4, "NO_MATCH": 0.1,
                   "CLARIFY": 0.05, "PLAN_REQUIRED": 0.05})
    assert standards.d1_review(ADVICE["actions"][1], post_json=post)["status"] == "ambiguous_tie"
    post, _ = _d1(TimeoutError("slow"))
    assert standards.d1_review(ADVICE["actions"][1], post_json=post) == {"status": "unavailable", "reason": "TimeoutError"}
    post, seen = _d1({"preserve_for_owner": 1.0})
    assert standards.d1_review(ADVICE["actions"][1], origin="http://10.0.0.5:11437", post_json=post)["status"] == "unavailable"
    assert seen == []


def test_decisions_are_recorded_once_as_advisory_audit_logs(tmp_path):
    with UrtLogStore(tmp_path) as store:
        first = standards.record_decisions(store, ADVICE, repository="demo", now_us=1_800_000_000_000_000)
        again = standards.record_decisions(store, ADVICE, repository="demo", now_us=1_800_000_000_000_001)
        rows = store.query(AccessContext(principal="wellman", groups=frozenset({"group:ops"})), source="wellman-standards")
    assert len(first) == 2 and again == []
    by_uri = {row["uri"]["raw"]: row for row in rows}
    settle = by_uri["proc://wellmanifest/new-project/settle"]
    assert settle["log_type"] == "audit" and settle["metadata"]["advisory_only"] is True
    assert settle["metadata"]["execution_allowed"] is False and settle["metadata"]["standard"] == "wellmanifest/new-project"


def test_decision_operations_are_registered_with_their_effects(tmp_path):
    with UrtLogStore(tmp_path) as store, UnifiedRegistry(tmp_path, policy=store.policy) as registry:
        assert standards.register_decision_operations(registry, ADVICE) == 2
        found = registry.search(AccessContext(principal="wellman", groups=frozenset({"group:ops"})), kind="uri",
                                prefix="op/proc/wellmanifest", limit=10)
    effects = {item["address"]: item["effects"] for item in found}
    assert effects == {"proc://wellmanifest/new-project/settle": ["write"],
                       "proc://wellmanifest/worktrees/owner-review": ["read"]}


def test_decide_standards_reviews_only_undecided_items(tmp_path):
    run, _ = _runner()
    post, seen = _d1({"preserve_for_owner": 0.9, "archive_then_settle": 0.04, "NO_MATCH": 0.03,
                      "CLARIFY": 0.02, "PLAN_REQUIRED": 0.01})
    with UrtLogStore(tmp_path / "state") as store:
        report = standards.decide_standards(store, tmp_path / "state", tmp_path / "demo", runner=run, post_json=post)
    assert report["recorded"] == 2 and report["registered_operations"] == 2
    assert list(report["d1_reviews"]) == ["ticket-002--data"] and len(seen) == 1
    assert report["execution_allowed"] is False


def test_d1_endpoint_and_model_come_from_the_environment(monkeypatch):
    from urtlog.decision import d1_model, oqllm_origin
    assert (oqllm_origin(), d1_model()) == ("http://127.0.0.1:11437", "d1:3b")
    monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:19999")
    monkeypatch.setenv("URTLOG_D1_MODEL", "d1-ultra")
    seen = {}

    def post(origin, path, payload, timeout):
        seen.update(origin=origin, model=payload["model"])
        return {"answers": {"standards_review": "NO_MATCH"}, "probabilities": {"standards_review": {"NO_MATCH": 1.0}}}

    standards.d1_review({"id": "a"}, post_json=post)
    assert seen == {"origin": "http://127.0.0.1:19999", "model": "d1-ultra"}
