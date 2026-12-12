"""Delivery triage contract and normal UriBus entry points."""

from __future__ import annotations

from contextlib import closing

import pytest

from urtlog import AccessContext, UnifiedRegistry, UrnVault, UrtLogStore, UrtServiceFacade
from urtlog.resource_access import export_resource_access_catalog
from urtlog.uribus import UriBusAuthError
from urtlog.uribus_delivery import DELIVERY_CATALOG, DELIVERY_CLASSIFY, DELIVERY_HANDLERS, DELIVERY_TRIAGE, _catalog, classify_delivery


SUBJECT = {"repository": "semcod/planfile", "pull_request": 517, "head_sha": "a" * 40, "base_sha": "b" * 40}


def observation(state, subject=SUBJECT):
    return {"subject": dict(subject), "state": state, "observed_at": "2026-12-12T09:18:00Z"}


def request(subject=SUBJECT, **states):
    return {
        "subject": dict(subject),
        "observations": {source: observation(state, subject) for source, state in states.items()},
    }


def test_stale_queue_and_ready_repair_remain_independent_findings():
    result = classify_delivery(request(
        github="open", planfile_queue="index_stale", planfile="ready",
        onedev="dependency_pin_mismatch", checks="failed", willman="available",
    ))
    assert result["primary"] == {
        "source": "planfile_queue", "phase": "intake", "state": "blocked", "reason_code": "ticket_index_stale",
        "owner": "planfile", "next_action": "reconcile_queue_index",
    }
    assert [item["reason_code"] for item in result["findings"]] == [
        "ticket_index_stale", "dependency_pin_mismatch", "required_checks_failed", "repair_ready",
    ]
    assert result["findings"][-1]["state"] == "waiting"


@pytest.mark.parametrize(("ticket_state", "reason_code", "state"), [
    ("ready", "repair_ready", "waiting"),
    ("claimed", "repair_claimed", "waiting"),
    ("running", "repair_running", "running"),
    ("waiting_dependency", "repair_waiting_dependency", "blocked"),
    ("canceled", "repair_canceled", "blocked"),
])
def test_ticket_progress_names_the_next_step(ticket_state, reason_code, state):
    result = classify_delivery(request(github="open", planfile=ticket_state))
    assert result["primary"]["reason_code"] == reason_code
    assert result["primary"]["state"] == state


def test_conflict_profile_review_and_runner_are_distinct():
    result = classify_delivery(request(
        github="conflicting", checks="runner_unavailable", onedev="profile_not_admitted",
        publication_policy="scheduled_scan_disabled", validator="review_required",
    ))
    assert [item["reason_code"] for item in result["findings"]] == [
        "pr_conflict", "verification_profile_not_admitted", "check_runner_unavailable",
        "scheduled_scan_disabled", "independent_review_required",
    ]


@pytest.mark.parametrize("revision", ["head_sha", "base_sha"])
def test_stale_results_cannot_advance_publication(revision):
    payload = request(github="open", checks="passed", validator="approved", publication_policy="admitted")
    previous = {**SUBJECT, revision: "c" * 40}
    payload["observations"]["validator"] = observation("approved", previous)
    result = classify_delivery(payload)
    assert result["primary"]["reason_code"] == "delivery_evidence_incomplete"
    assert "validator" not in result["observations"]
    assert result["stale_observations"][0]["mismatches"] == [revision]
    assert result["stale_observations"][0]["reason_code"] == "subject_revision_changed"
    assert result["execution_authorized"] is False


def test_green_checks_and_review_require_current_publication_admission():
    payload = request(github="open", checks="passed", validator="approved")
    assert classify_delivery(payload)["primary"]["state"] == "unknown"
    payload["observations"]["publication_policy"] = observation("admitted")
    result = classify_delivery(payload)
    assert result["primary"]["reason_code"] == "publication_evidence_ready"
    assert result["execution_authorized"] is False


def test_queue_read_failure_does_not_block_an_already_running_repair():
    result = classify_delivery(request(github="open", planfile_queue="unavailable", planfile="running"))
    assert result["primary"]["reason_code"] == "repair_running"
    assert result["observations"]["planfile_queue"]["state"] == "unavailable"


@pytest.mark.parametrize(("github_state", "reason_code"), [
    ("merged_by_owner", "manual_owner_override"),
    ("merged_by_validator", "autonomous_validator_merge"),
    ("closed", "closed_unmerged"),
    ("merged_unverified", "merge_actor_unverified"),
])
def test_terminal_readback_supersedes_inflight_work(github_state, reason_code):
    result = classify_delivery(request(github=github_state, planfile="ready", onedev="running"))
    assert result["primary"]["phase"] == "terminal"
    assert [item["reason_code"] for item in result["findings"]] == [reason_code]
    assert result["publication_mode"] == {
        "merged_by_owner": "manual-owner-override",
        "merged_by_validator": "autonomous-validator-proof",
    }.get(github_state)


def test_observation_for_another_pr_fails_closed():
    payload = request(github="open")
    payload["observations"]["onedev"] = observation("passed", {**SUBJECT, "pull_request": 518})
    with pytest.raises(ValueError, match="requested repository and PR"):
        classify_delivery(payload)


def test_reference_rejects_url_userinfo():
    payload = request(github="open")
    payload["observations"]["github"]["evidence_ref"] = "https://identity@github.com/org/repo/pull/517"
    with pytest.raises(ValueError, match="bounded reference"):
        classify_delivery(payload)


def _ctx(role):
    return AccessContext(principal="triage-client", roles=frozenset({role}), groups=frozenset({"ops"}),
                         max_sensitivity="internal")


def test_facade_exports_read_only_procedures_and_groups(tmp_path):
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "registry")) as registry:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), registry)
        ctx = _ctx("assistant")
        assert set(DELIVERY_HANDLERS) <= set(facade.uribus_status(ctx)["handlers"])
        resources = export_resource_access_catalog(registry, ctx, uribus=facade.uribus)["resources"]
        assert {item["address"]: item["effects"] for item in resources if item["address"] in DELIVERY_HANDLERS} == {
            uri: ["observe"] for uri in DELIVERY_HANDLERS
        }
        catalog = facade.uribus_call(ctx, {"uri": DELIVERY_CATALOG})["result"]
        assert catalog["sources"]["planfile"]["claimed"]["reason_code"] == "repair_claimed"
        first = request(github="open", planfile_queue="index_stale", planfile="ready")
        second = request({**SUBJECT, "pull_request": 518}, github="open", planfile_queue="index_stale")
        third = request({**SUBJECT, "pull_request": 519}, github="conflicting")
        outcome = facade.uribus_call(ctx, {"uri": DELIVERY_TRIAGE, "arguments": {"items": [first, second, third]}})
        assert outcome["ok"] and outcome["plan_event_id"] and outcome["log_event_id"]
        groups = outcome["result"]["groups"]
        assert [(g["owner"], g["reason_code"], g["count"]) for g in groups] == [
            ("coding-agent", "pr_conflict", 1), ("planfile", "ticket_index_stale", 2),
        ]
        assert not facade.uribus_call(ctx, {"uri": DELIVERY_TRIAGE, "arguments": {"items": [first, first]}})["ok"]
        with pytest.raises(UriBusAuthError, match="FORBIDDEN"):
            facade.uribus_call(_ctx("viewer"), {"uri": DELIVERY_CLASSIFY, "arguments": first})


def test_unrecognized_state_is_quarantined_after_known_blockers():
    payload = request(github="open", checks="failed", planfile="teleported")
    result = classify_delivery(payload)
    findings = {item["source"]: item for item in result["findings"]}
    assert findings["checks"]["reason_code"] == "required_checks_failed"
    assert findings["planfile"] == {
        "source": "planfile", "phase": "observation", "state": "unknown",
        "reason_code": "delivery_state_unrecognized", "owner": "observer", "next_action": "register_state_alias",
    }
    assert result["observations"]["planfile"]["state"] == "teleported"
    assert result["observations"]["planfile"]["state_unknown"] is True
    assert result["execution_authorized"] is False
    assert len(result["catalog_digest"]) == 64


def test_unrecognized_state_alone_is_the_primary_finding():
    result = classify_delivery(request(github="OPEN", planfile="teleported"))
    assert result["observations"]["github"]["state"] == "open"
    assert result["primary"]["reason_code"] == "delivery_state_unrecognized"
    assert result["primary"]["source"] == "planfile"
    assert result["primary"]["state"] == "unknown"


def test_observation_extensions_are_digested_not_echoed():
    payload = request(github="open")
    payload["observations"]["github"]["detail"] = {"alias": "x", "attempt": 2}
    result = classify_delivery(payload)
    observation = result["observations"]["github"]
    assert observation["extensions"]["keys"] == ["detail"]
    assert len(observation["extensions"]["sha256"]) == 64
    assert "detail" not in observation
    assert observation["state_unknown"] is False


def test_extension_budget_fails_closed():
    payload = request(github="open")
    payload["observations"]["github"].update({f"k{index}": "v" for index in range(33)})
    with pytest.raises(ValueError, match="too many extension fields"):
        classify_delivery(payload)
    payload = request(github="open")
    payload["observations"]["github"]["huge"] = "x" * 4097
    with pytest.raises(ValueError, match="byte budget"):
        classify_delivery(payload)


def test_catalog_exposes_digest_and_unknown_state_policy():
    catalog = _catalog({})
    assert catalog["version"] == "uritime.uribus.delivery-catalog/v1"
    assert catalog["digest"] == classify_delivery(request(github="open"))["catalog_digest"]
    assert catalog["extension_fields"]["unknown_state"]["reason_code"] == "delivery_state_unrecognized"


def test_planfile_state_aliases_resolve_to_canonical_findings():
    cases = [
        ("in-progress", "repair_running", "running", "running"),
        ("in_progress", "repair_running", "running", "running"),
        ("pending", "repair_pending", "waiting", "pending"),
        ("waiting_input", "repair_waiting_input", "waiting", "waiting_input"),
        ("blocked", "repair_blocked", "blocked", "blocked"),
        ("cancelled", "repair_canceled", "blocked", "canceled"),
        ("error", "repair_failed", "blocked", "failed"),
    ]
    for raw, reason, finding_state, canonical_state in cases:
        result = classify_delivery(request(github="open", planfile=raw))
        assert result["primary"]["reason_code"] == reason
        assert result["primary"]["state"] == finding_state
        assert result["observations"]["planfile"]["state"] == canonical_state
        assert result["observations"]["planfile"]["state_unknown"] is False
        assert all(item["reason_code"] != "delivery_state_unrecognized" for item in result["findings"])


def test_done_and_succeeded_planfile_states_are_terminal_positive():
    for raw, canonical in (("done", "done"), ("succeeded", "done"), ("success", "done"), ("finished", "finished")):
        result = classify_delivery(request(github="open", planfile=raw))
        assert result["observations"]["planfile"]["state"] == canonical
        assert result["observations"]["planfile"]["state_unknown"] is False
        assert result["primary"]["reason_code"] == "delivery_evidence_incomplete"
        assert all(item["reason_code"] != "delivery_state_unrecognized" for item in result["findings"])


def test_other_source_aliases_resolve_without_quarantine():
    merged = classify_delivery(request(github="merged"))
    assert merged["primary"]["reason_code"] == "merge_actor_unverified"
    assert merged["observations"]["github"]["state"] == "merged_unverified"

    onedev = classify_delivery(request(github="open", onedev="in-progress"))
    assert onedev["primary"]["reason_code"] == "onedev_running"
    assert onedev["observations"]["onedev"]["state"] == "running"

    checks = classify_delivery(request(github="open", checks="in_progress"))
    assert checks["primary"]["reason_code"] == "required_checks_pending"
    assert checks["observations"]["checks"]["state"] == "pending"


def test_catalog_exposes_state_aliases():
    catalog = _catalog({})
    assert catalog["state_aliases"]["planfile"]["in_progress"] == "running"
    assert catalog["state_aliases"]["github"]["merged"] == "merged_unverified"
    assert catalog["digest"] == classify_delivery(request(github="open"))["catalog_digest"]
