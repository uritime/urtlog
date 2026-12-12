"""Versioned vocabulary catalog and classifier contract."""

from __future__ import annotations

from contextlib import closing

import pytest

from urtlog import AccessContext, UnifiedRegistry, UrnVault, UrtLogStore, UrtServiceFacade
from urtlog.resource_access import export_resource_access_catalog
from urtlog.uribus import UriBusAuthError
from urtlog.uribus_vocabulary import (
    VOCABULARY_CATALOG,
    VOCABULARY_CLASSIFY,
    VOCABULARY_HANDLERS,
    VOCABULARY_VERSION,
    catalog_digest,
    classify_vocabulary,
    vocabulary_catalog,
)


def request(*items):
    return {"items": [{"domain": domain, "value": value} for domain, value in items]}


def classify(domain, value):
    return classify_vocabulary(request((domain, value)))["results"][0]


def test_catalog_is_versioned_digested_and_closed():
    catalog = vocabulary_catalog({})
    assert catalog["schema"] == "uritime.uribus.vocabulary-catalog/v1"
    assert catalog["version"] == VOCABULARY_VERSION
    assert catalog["digest"] == catalog_digest()
    assert len(catalog["digest"]) == 64
    assert catalog["execution_authorized"] is False
    assert {"execution_state", "provider", "provider_status", "harness", "process",
            "sodl_failure_class", "sodl_reason_code", "ticket_state"} <= set(catalog["domains"])
    for domain in catalog["domains"].values():
        assert domain["unknown"] == "unknown"
        assert domain["unknown_policy"] == "quarantine"
        assert domain["canonical"] == sorted(domain["canonical"])


def test_exact_casefold_and_alias_resolution():
    assert classify("provider", "z-ai") == {
        "domain": "provider", "value": "z-ai", "canonical": "zai", "matched_by": "alias", "quarantine": False,
    }
    assert classify("provider", "Zai")["canonical"] == "zai"
    assert classify("execution_state", "in_progress")["canonical"] == "running"
    assert classify("execution_state", "in_progress")["matched_by"] == "alias"
    assert classify("ticket_state", "closed")["canonical"] == "done"
    assert classify("sodl_reason_code", "controller_cycle_time_budget_exhausted")["matched_by"] == "exact"
    assert classify("sodl_failure_class", "budget_exhausted")["canonical"] == "cycle_budget_exhausted"


def test_unknown_values_are_quarantined_without_failing():
    outcome = classify_vocabulary(request(("execution_state", "teleported"), ("provider", "mystery")))
    assert outcome["unknown_count"] == 2
    assert [item["canonical"] for item in outcome["results"]] == ["unknown", "unknown"]
    assert all(item["quarantine"] is True for item in outcome["results"])
    assert outcome["quarantined"] == [
        {"domain": "execution_state", "value": "teleported"},
        {"domain": "provider", "value": "mystery"},
    ]
    assert outcome["execution_authorized"] is False


def test_catalog_digest_matches_classification_generation():
    outcome = classify_vocabulary(request(("process", "hr-control")))
    assert outcome["catalog_digest"] == catalog_digest()
    assert outcome["results"][0]["canonical"] == "control"


def test_invalid_requests_fail_closed():
    with pytest.raises(ValueError, match="unknown vocabulary domain"):
        classify_vocabulary(request(("unknown_domain", "value")))
    with pytest.raises(ValueError, match="between 1 and 100"):
        classify_vocabulary({"items": []})
    with pytest.raises(ValueError, match="bounded printable"):
        classify_vocabulary(request(("execution_state", "x" * 201)))
    with pytest.raises(ValueError, match="invalid classification fields"):
        classify_vocabulary({"items": [{"domain": "provider", "value": "zai", "extra": True}]})


def _ctx(role):
    return AccessContext(principal="vocabulary-client", roles=frozenset({role}), groups=frozenset({"ops"}),
                         max_sensitivity="internal")


def test_facade_exports_observe_procedures_and_roles(tmp_path):
    with closing(UrtLogStore(tmp_path / "store")) as store, closing(UnifiedRegistry(tmp_path / "registry")) as registry:
        facade = UrtServiceFacade(store, UrnVault(tmp_path / "vault"), registry)
        ctx = _ctx("assistant")
        assert set(VOCABULARY_HANDLERS) <= set(facade.uribus_status(ctx)["handlers"])
        resources = export_resource_access_catalog(registry, ctx, uribus=facade.uribus)["resources"]
        assert {item["address"]: item["effects"] for item in resources if item["address"] in VOCABULARY_HANDLERS} == {
            uri: ["observe"] for uri in VOCABULARY_HANDLERS
        }
        catalog = facade.uribus_call(ctx, {"uri": VOCABULARY_CATALOG})["result"]
        assert catalog["domains"]["execution_state"]["aliases"]["in_progress"] == "running"
        outcome = facade.uribus_call(ctx, {"uri": VOCABULARY_CLASSIFY, "arguments": request(
            ("provider", "antigravity"), ("provider", "z-ai"), ("execution_state", "teleported"),
        )})
        assert outcome["ok"] and outcome["plan_event_id"] and outcome["log_event_id"]
        assert [item["canonical"] for item in outcome["result"]["results"]] == ["agy", "zai", "unknown"]
        assert outcome["result"]["unknown_count"] == 1
        with pytest.raises(UriBusAuthError, match="FORBIDDEN"):
            facade.uribus_call(_ctx("viewer"), {"uri": VOCABULARY_CLASSIFY, "arguments": request(("provider", "zai"))})
