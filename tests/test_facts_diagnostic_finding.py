"""A retired advice profile is reported as a shared D03 incident (PLF-056 / ticket-265)."""
import hashlib
import json
import re
from urllib.error import HTTPError

import pytest

from urtlog.facts import OPTIONS, observe_check, profile_gone_finding, retry_facts
from urtlog.store import UrtLogStore

# Computed by subactor/observability services/ops-observer/src/incident-evidence.mjs
# (diagnosticFindingIdentity) for the record built in test_identity_matches_observability.
OBSERVABILITY_ID = "finding:24b96bc9c53f279ee7eacdea2b93b653c30dbdea578593f8340d8d4d08548ca1"
OBSERVABILITY_FINGERPRINT = "9659908311d335a51d92f5dca7434c5f8ac4543e12df6821abc4e5ce36bec3ae"


def identity(finding):
    """Python form of diagnosticFindingIdentity: JSON.stringify of a string array, SHA-256."""
    def digest(values):
        return hashlib.sha256(json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    scope = [finding["schema"], finding["owner"], finding["repository"], finding["environment"]]
    return ("finding:" + digest([*scope, finding["producer"], finding["occurrence"]]),
            digest([*scope, finding["resource"], finding["cause"], finding["expected"], finding["observed"]]))


@pytest.fixture
def scope(monkeypatch):
    monkeypatch.setenv("URTLOG_INCIDENT_OWNER", "semcod")
    monkeypatch.setenv("URTLOG_INCIDENT_ENVIRONMENT", "workstation")


@pytest.fixture
def clock(monkeypatch):
    now = [1_800_000_000_000_000_000]
    monkeypatch.setattr("urtlog.facts.time.time_ns", lambda: now[0])
    return now


def sample(i=1):
    return {"event_type": "check.fact", "operation": f"ops.check-{i}", "repository": "semcod/monag",
            "failure_code": "empty", "evidence_digest": "a" * 64, "source_event_id": f"reading-{i}",
            "occurred_at": f"2026-11-23T19:00:{i:02d}Z", "outcome": "failure"}


def gone(origin, path, packet, timeout):
    raise HTTPError(origin + path, 410, "gone", {}, None)


def healthy(origin, path, packet, timeout):
    return {"probabilities": {"diagnosis": {k: int(k == "CHECK_PRODUCER") for k in OPTIONS}}}


def test_identity_matches_observability(scope):
    finding = profile_gone_finding("semcod/monag", "b" * 64, "fact-episode", "fact-attempt-x-failed",
                                   1_800_000_000_000_000)
    assert identity(finding) == (OBSERVABILITY_ID, OBSERVABILITY_FINGERPRINT)
    assert finding["observed_at"] == "2027-01-15T08:00:00.000000Z"
    assert finding["valid_until"] == "2027-01-15T09:00:00.000000Z"
    assert all(re.fullmatch(r"ni:///sha-256;[0-9a-f]{64}", finding[k])
               for k in ("occurrence", "evidence", "trace", "expected", "observed"))


@pytest.mark.parametrize(("owner", "environment", "repository"), [
    ("", "workstation", "semcod/monag"),
    ("semcod", "", "semcod/monag"),
    ("Semcod", "workstation", "semcod/monag"),
    ("semcod", "workstation", "Semcod/Monag"),
])
def test_no_record_without_a_valid_scope(monkeypatch, owner, environment, repository):
    monkeypatch.setenv("URTLOG_INCIDENT_OWNER", owner)
    monkeypatch.setenv("URTLOG_INCIDENT_ENVIRONMENT", environment)
    assert profile_gone_finding(repository, "b" * 64, "e", "x", 1_800_000_000_000_000) is None


def test_410_failures_share_one_fingerprint_and_recovery_resolves_it(tmp_path, scope, monkeypatch, clock):
    monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:11437")
    with UrtLogStore(tmp_path) as store:
        results = [observe_check(store, sample(i), principal="ops", post_json=gone) for i in (1, 2)]
        failures = [store.get_record(r["error_event_id"]) for r in results]
        findings = [f.metadata["diagnostic_finding"] for f in failures]
        ids, prints = zip(*map(identity, findings))
        assert len(set(prints)) == 1 and len(set(ids)) == 2
        assert {f["cause"] for f in findings} == {"decision_profile_gone"}
        assert findings[0]["resource"] == "advice-" + failures[0].metadata["advice_profile"]

        # A new decision profile answers: each episode records one recovery of the retired profile.
        monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:11438")
        clock[0] += 61_000_000_000  # past the retry backoff
        answered = retry_facts(store, principal="ops", limit=20, post_json=healthy)
        assert [a["advice"] for a in answered] == ["received", "received"]
        for failure, finding in zip(failures, findings):
            resolved = store.get_record(failure.event_id + "-resolved")
            assert (resolved.source, resolved.status, resolved.causation_id) == (
                "oqllm-fact-attempt", "succeeded", failure.event_id)
            assert resolved.metadata["resolved_cause"] == "decision_profile_gone"
            assert resolved.metadata["advice_profile"] == failure.metadata["advice_profile"]
            assert identity(resolved.metadata["diagnostic_finding"])[1] == prints[0]
        count = store.conn.execute("SELECT count(*) FROM events WHERE event_id LIKE '%-resolved'").fetchone()[0]
        assert count == 2
        assert retry_facts(store, principal="ops", limit=20, post_json=healthy) == []


def test_other_failures_and_unconfigured_hosts_emit_no_record(tmp_path, monkeypatch):
    monkeypatch.delenv("URTLOG_INCIDENT_OWNER", raising=False)

    def unavailable(origin, path, packet, timeout):
        raise HTTPError(origin + path, 503, "busy", {}, None)

    with UrtLogStore(tmp_path) as store:
        result = observe_check(store, sample(1), principal="ops", post_json=gone)
        assert "diagnostic_finding" not in store.get_record(result["error_event_id"]).metadata
        monkeypatch.setenv("URTLOG_INCIDENT_OWNER", "semcod")
        monkeypatch.setenv("URTLOG_INCIDENT_ENVIRONMENT", "workstation")
        result = observe_check(store, sample(2), principal="ops", post_json=unavailable)
        assert "diagnostic_finding" not in store.get_record(result["error_event_id"]).metadata


def test_reflex_recognises_the_shared_fingerprint_and_recovery(tmp_path, scope, monkeypatch, clock):
    recurrence = pytest.importorskip("reflex.incident_recurrence")
    monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:11437")
    with UrtLogStore(tmp_path) as store:
        failed = store.get_record(observe_check(store, sample(1), principal="ops", post_json=gone)["error_event_id"])
        monkeypatch.setenv("URTLOG_OQLLM_URL", "http://127.0.0.1:11438")
        clock[0] += 61_000_000_000
        retry_facts(store, principal="ops", limit=20, post_json=healthy)
        rows = [dict(zip([c[0] for c in cursor.description], row)) for cursor in
                [store.conn.execute("SELECT * FROM events WHERE source='oqllm-fact-attempt' ORDER BY seq")]
                for row in cursor.fetchall()]
    observed = [o for o in map(recurrence.incident_observation, rows) if o]
    expected = identity(failed.metadata["diagnostic_finding"])[1]
    assert [o["shared_fingerprint"] for o in observed] == [expected, expected]
