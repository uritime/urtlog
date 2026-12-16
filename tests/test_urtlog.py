from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import time

import pytest

from urtlog import (
    AccessContext,
    AccessDeniedError,
    AclRule,
    Custody,
    DataRef,
    OperationUri,
    PolyglotUriCatalog,
    RegistryEntry,
    ResolvedCapability,
    SecurityPolicy,
    UnifiedRegistry,
    UrtClient,
    UrtDecisionAdvisor,
    UrtEventRecord,
    UrtExecutor,
    UrtLogStore,
    UrtMcpServer,
    UrtServiceFacade,
    UrtTime,
    UrnVault,
    adapt_diagit_findings,
    adapt_heyasa_urievents_sqlite,
    adapt_monag_snapshot,
    adapt_reflex_analysis,
    adapt_willman_events_sqlite,
    build_rest_server,
    parse_dsl_line,
)
from urtlog.dsl import format_utc_us, parse_utc_us
from urtlog import registry as registry_module
from urtlog import poa_catalog
from urtlog.poa_catalog import validate_snapshot


ADMIN = AccessContext(principal="tom", roles=frozenset({"admin", "operator"}), max_sensitivity="secret")
HEYASA = AccessContext(principal="heyasa", roles=frozenset({"assistant"}), max_sensitivity="internal")
GUEST = AccessContext(principal="guest", roles=frozenset({"viewer"}), max_sensitivity="public")


def test_dsl_roundtrip_for_log_and_plan() -> None:
    log_line = (
        "LOG URT(at=2026-11-20T17:00:00Z, range=2026-11-20T17:00:00Z/2026-11-20T17:00:12Z, step=PT0S) "
        "URI(diagit://fleet/audit/dirty_worktree?repo=heyasa/willman) "
        "URN_IN(urn:uritime:git:repo:heyasa/willman) "
        "URN_OUT(urn:uritime:diagit:finding:f-001) "
        "STATUS(failed)"
    )
    rec = parse_dsl_line(log_line, source="diagit", actor="semcod/diagit")
    assert rec.kind == "log"
    assert rec.urt.urt_kind == "interval"
    assert rec.uri.scheme == "diagit" and rec.uri.service == "fleet"
    assert rec.uri.process == "audit" and rec.uri.action == "dirty_worktree"
    assert rec.repository == "heyasa/willman"
    assert rec.status == "failed"
    assert rec.inputs[0].urn == "urn:uritime:git:repo:heyasa/willman"
    assert rec.outputs[0].urn == "urn:uritime:diagit:finding:f-001"

    reparsed = parse_dsl_line(rec.to_dsl(), source="diagit", actor="semcod/diagit")
    assert reparsed.to_dsl() == rec.to_dsl()

    plan_line = (
        "PLAN URT(at=2026-11-20T19:00:00Z, range=2026-11-20T19:00:00Z/2026-11-20T19:05:00Z, step=PT300S) "
        "URI(proc://heyasa/willman/retire_stale_observations?repo=heyasa/willman) "
        "URN_IN(urn:uritime:diagit:finding:f-001) "
        "URN_OUT(urn:uritime:receipt:willman:retire-001) "
        "STATUS(planned)"
    )
    plan = parse_dsl_line(plan_line)
    assert plan.kind == "intent"
    assert plan.urt.urt_kind == "rate"
    assert plan.urt.step_seconds == 300
    assert plan.outputs[0].planned is True

    with pytest.raises(ValueError):
        parse_dsl_line(plan_line.replace("STATUS(planned)", "STATUS(succeeded)"))


def test_security_redaction_drop_and_vault_isolation(tmp_path: Path) -> None:
    policy = SecurityPolicy(
        rules=(
            AclRule(
                target="urn",
                pattern="urn:uritime:secret:*",
                allowed_roles=frozenset({"admin"}),
                min_sensitivity="secret",
                on_deny="redact",
            ),
            AclRule(
                target="uri",
                pattern="proc://billing/*",
                allowed_principals=frozenset({"tom"}),
                min_sensitivity="restricted",
                on_deny="drop",
            ),
        )
    )
    vault = UrnVault(tmp_path / "vault", policy=policy)
    secret_ref = vault.put(
        "urn:uritime:secret:api-token-snapshot",
        {"token": "test-only"},
        sensitivity="secret",
        owner_principal="tom",
        allowed_roles=frozenset({"admin"}),
    )

    with UrtLogStore(tmp_path / "store", policy=policy) as store:
        secret_evt = UrtEventRecord(
            event_id="evt-secret-1",
            kind="log",
            source="dockuri",
            urt=UrtTime(at_us=parse_utc_us("2026-11-20T17:10:00Z")),
            uri=OperationUri.parse("proc://subactor/validator/verify"),
            inputs=(secret_ref,),
            outputs=(DataRef(urn="urn:uritime:receipt:validator:ok", sensitivity="internal"),),
            status="succeeded",
            repository="heyasa/willman",
            sensitivity="internal",
            owner_principal="tom",
            summary="verified PR with token",
        )
        billing_evt = UrtEventRecord(
            event_id="evt-billing-1",
            kind="log",
            source="dockuri",
            urt=UrtTime(at_us=parse_utc_us("2026-11-20T17:11:00Z")),
            uri=OperationUri.parse("proc://billing/invoice/charge"),
            inputs=(DataRef(urn="urn:uritime:invoice:42", sensitivity="restricted"),),
            outputs=(),
            status="succeeded",
            sensitivity="restricted",
            owner_principal="tom",
            summary="billing charge",
        )
        assert store.append(secret_evt) is True
        assert store.append(billing_evt) is True

        # Admin sees both events unredacted and can dereference vault
        admin_rows = store.query(ADMIN)
        assert len(admin_rows) == 2
        raw, meta = vault.get("urn:uritime:secret:api-token-snapshot", ADMIN)
        assert json.loads(raw)["token"] == "test-only"
        assert meta["digest"] == secret_ref.digest

        # Heyasa (internal) gets billing dropped and secret URN redacted
        heyasa_rows = store.query(HEYASA)
        assert [r["event_id"] for r in heyasa_rows] == ["evt-secret-1"]
        assert heyasa_rows[0]["inputs"][0]["redacted"] is True
        assert "top-secret" not in json.dumps(heyasa_rows)
        assert "api-token-snapshot" not in heyasa_rows[0]["dsl"]

        # Oracle protection: Heyasa cannot probe secret URN existence via input_urn filter
        assert store.query(HEYASA, input_urn="urn:uritime:secret:api-token-snapshot") == []
        with pytest.raises(AccessDeniedError):
            vault.get("urn:uritime:secret:api-token-snapshot", HEYASA)

        # Guest (public) cannot see internal or restricted events unredacted
        guest_rows = store.query(GUEST)
        assert len(guest_rows) == 1
        assert "uri" in guest_rows[0]["redacted_fields"]
        assert store.query(GUEST, text_query="validator") == []


def test_full_text_query_accepts_hyphenated_identifiers(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path / "store") as store:
        for event_id, summary in (
            ("matching-ticket", "Discovery failed for PLF-30356"),
            ("other-event", "Discovery reopened before PLF assigned 30356"),
        ):
            store.append(UrtEventRecord(
                event_id=event_id,
                kind="log",
                source="validator-agent",
                urt=UrtTime(at_us=parse_utc_us("2026-11-24T20:00:00Z")),
                uri=OperationUri.parse("proc://test/planfile/discovery/v1"),
                summary=summary,
            ))

        for text_query in (" PLF-30356 ", '"PLF-30356"', "discovery NOT reopened"):
            rows = store.query(ADMIN, text_query=text_query)
            assert [row["event_id"] for row in rows] == ["matching-ticket"]


def test_full_text_query_accepts_uri_shaped_text(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path / "store") as store:
        store.append(UrtEventRecord(
            event_id="fleet-bus",
            kind="log",
            source="uribus",
            urt=UrtTime(at_us=parse_utc_us("2026-12-13T00:00:00Z")),
            uri=OperationUri.parse("proc://uribus/fleet"),
            summary="fleet discovery completed",
        ))

        for text_query in ("proc://uribus/fleet", "  proc://uribus/fleet  "):
            rows = store.query(ADMIN, text_query=text_query)
            assert [row["event_id"] for row in rows] == ["fleet-bus"]
        assert store.query(ADMIN, text_query="proc/fleet") == []
        assert store.query(ADMIN, text_query="AND") == []


def test_contract_record_defines_transparent_terms_and_roundtrips(tmp_path: Path) -> None:
    digest = "sha256:" + hashlib.sha256(b"activity-registry-contract").hexdigest()
    term_digest = "sha256:" + hashlib.sha256(b"activity-registry-terms").hexdigest()
    line = (
        "CONTRACT URT(at=2026-12-13T00:00:00Z) "
        "URI(contract://wellmanifest/activity-registry/v1) "
        "URN_IN(urn:uritime:contract:source) "
        "URN_OUT(urn:uritime:contract:published) "
        f"STATUS(active) CONTRACT(id=activity-registry, digest={digest}, "
        "parties=human:tom|bot:validator, "
        f"terms=urn:uritime:contract:terms|{term_digest}, "
        "effective=2026-12-13T00:00:00Z, expires=2026-12-14T00:00:00Z) "
        "META(summary=Framework activity registry contract)"
    )
    record = parse_dsl_line(line, source="contracts", actor="human:tom")
    assert record.kind == "contract"
    assert record.status == "active"
    assert record.stage == "ratified"
    assert record.log_type == "contract"
    assert record.summary == "Framework activity registry contract"
    contract = record.metadata["contract"]
    assert contract["id"] == "activity-registry"
    assert contract["digest"] == digest
    assert contract["parties"] == ["human:tom", "bot:validator"]
    assert contract["terms"] == ["urn:uritime:contract:terms", term_digest]
    assert contract["effective"] == "2026-12-13T00:00:00Z"
    assert contract["expires"] == "2026-12-14T00:00:00Z"

    serialized = record.to_dsl()
    assert serialized.startswith("CONTRACT ")
    assert "CONTRACT(" in serialized
    reparsed = parse_dsl_line(serialized, source="contracts", actor="human:tom")
    assert reparsed.kind == "contract"
    assert reparsed.status == "active"
    assert reparsed.metadata["contract"] == contract
    restored = UrtEventRecord.from_dict(record.to_dict())
    assert restored.kind == "contract"
    assert restored.metadata["contract"] == contract

    with UrtLogStore(tmp_path / "store") as store:
        assert store.append(record) is True
        rows = store.query(ADMIN, text_query="activity")
        assert [row["event_id"] for row in rows] == [record.event_id]


def test_contract_rejects_missing_block_invalid_digest_or_raw_terms() -> None:
    digest = "sha256:" + hashlib.sha256(b"contract").hexdigest()
    base = (
        "CONTRACT URT(at=2026-12-13T00:00:00Z) URI(contract://wellmanifest/demo/v1) "
        "URN_IN(urn:uritime:contract:source) URN_OUT(urn:uritime:contract:published) "
        "STATUS(active)"
    )
    with pytest.raises(ValueError, match="require a CONTRACT"):
        parse_dsl_line(base)
    with pytest.raises(ValueError, match="digest"):
        parse_dsl_line(base + " CONTRACT(id=demo, digest=bad, parties=human:tom, terms=none)")
    with pytest.raises(ValueError, match="terms"):
        parse_dsl_line(base + f" CONTRACT(id=demo, digest={digest}, parties=human:tom, terms=free text)")
    with pytest.raises(ValueError, match="contract records require status"):
        parse_dsl_line(base.replace("STATUS(active)", "STATUS(succeeded)")
                       + f" CONTRACT(id=demo, digest={digest}, parties=human:tom, terms=none)")


def test_uribus_client_supports_contract_records() -> None:
    from urtlog.uribus_client import build_uribus_record

    digest = "sha256:" + hashlib.sha256(b"uribus-contract").hexdigest()
    record = build_uribus_record(
        kind="contract",
        uri="contract://wellmanifest/demo/v1",
        status="active",
        summary="Demo contract",
        metadata={"contract": {
            "id": "demo",
            "digest": digest,
            "parties": ["human:tom", "bot:validator"],
            "terms": ["urn:uritime:contract:demo-terms"],
        }},
        at_us=1_700_000_000_000_000,
    )
    assert record["kind"] == "contract"
    assert record["status"] == "active"
    assert record["stage"] == "ratified"
    assert record["log_type"] == "contract"
    assert "CONTRACT(id=demo" in record["dsl"]
    parsed = parse_dsl_line(record["dsl"], source="uribus", actor="human:tom")
    assert parsed.kind == "contract"
    assert parsed.metadata["contract"]["digest"] == digest


def test_lineage_and_future_dsl_plan_dag_with_cycle_detection(tmp_path: Path) -> None:
    with UrtLogStore(tmp_path / "store") as store:
        step2 = parse_dsl_line(
            "PLAN URT(at=2026-11-20T19:05:00Z) "
            "URI(proc://heyasa/willman/retire?repo=heyasa/willman) "
            "URN_IN(urn:uritime:plan:audit-out) "
            "URN_OUT(urn:uritime:plan:retire-out) "
            "STATUS(planned)"
        )
        step1 = parse_dsl_line(
            "PLAN URT(at=2026-11-20T19:00:00Z) "
            "URI(diagit://fleet/audit/scan?repo=heyasa/willman) "
            "URN_IN(urn:uritime:git:repo:heyasa/willman) "
            "URN_OUT(urn:uritime:plan:audit-out) "
            "STATUS(planned)"
        )
        step3 = parse_dsl_line(
            "PLAN URT(at=2026-11-20T19:10:00Z) "
            "URI(taskand://orchestrator/report/publish?repo=heyasa/willman) "
            "URN_IN(urn:uritime:plan:retire-out) "
            "URN_OUT(urn:uritime:plan:final-report) "
            "STATUS(planned)"
        )
        assert store.append_many([step2, step3, step1]) == 3

        dag = store.plan_dag(HEYASA, repository="heyasa/willman")
        assert dag["ok"] is True
        assert [s["event_id"] for s in dag["steps"]] == [step1.event_id, step2.event_id, step3.event_id]

        lineage = store.trace_lineage("urn:uritime:plan:final-report", HEYASA)
        assert len(lineage["upstream_chain"]) == 3

        # Inject a cycle: step1 depends on final-report -> must fail closed
        cyc = parse_dsl_line(
            "PLAN URT(at=2026-11-20T18:59:00Z) "
            "URI(proc://cycle/break/loop?repo=heyasa/willman) "
            "URN_IN(urn:uritime:plan:final-report) "
            "URN_OUT(urn:uritime:git:repo:heyasa/willman) "
            "STATUS(planned)"
        )
        store.append(cyc)
        # Note: cycle exists only if step1's input is produced by cyc AND cyc's input is produced by step3
        dag_cyclic = store.plan_dag(HEYASA, repository="heyasa/willman")
        assert dag_cyclic["ok"] is False
        assert set(dag_cyclic["cycle_event_ids"]) == {step1.event_id, step2.event_id, step3.event_id, cyc.event_id}


def test_adapters_polyglot_catalog_and_heyasa_brief_benchmark(tmp_path: Path) -> None:
    catalog = PolyglotUriCatalog()
    catalog.register(
        ResolvedCapability(
            uri="file:///home/tom/github/paxlet-com/willman/willman/observation_retirement.py#retire",
            runtime="file",
            language="python",
            target="/home/tom/github/paxlet-com/willman/willman/observation_retirement.py",
        )
    )
    assert catalog.resolve("urn:paxlet:example:hello").runtime == "paxlet"
    assert catalog.resolve("taskand://planner/plan/v1").runtime == "taskand"
    assert catalog.resolve("proc://taskand.dev/twin/environment/v1").runtime == "dockuri"
    assert catalog.resolve("file:///home/tom/github/paxlet-com/willman/willman/observation_retirement.py#retire").language == "python"

    reflex_sample = {
        "events": [
            {
                "occurred_at": "2026-11-20T16:50:00Z",
                "repository": "paxlet-com/willmux",
                "operation": "willman://operation/koru.inspect_tasks/v1",
                "outcome": "failure",
                "fingerprint": "fp-abc",
                "occurrences": 5,
                "source": "willmux.jsonl",
                "line": 12,
                "summary": "Task timeout under load",
            },
            {
                "occurred_at": "2026-11-20T16:51:00Z",
                "repository": "paxlet-com/willmux",
                "operation": "incident WMX-WINDOW-LOAD-FAILED",
                "outcome": "failure",
                "fingerprint": "fp-wmx",
                "occurrences": 2,
                "source": "willmux observations.jsonl",
                "line": 14,
                "summary": "Window load failed",
            },
        ],
        "proposals": [
            {
                "proposal_id": "prop-1",
                "proposal_code": "RFX-TIMEOUT",
                "target_repository": "paxlet-com/willmux",
                "title": "Inspect timeout receipt",
                "frequency": 5,
            }
        ],
    }
    diagit_sample = {
        "observed_at": "2026-11-20T16:55:00Z",
        "findings": [
            {"id": "f1", "repository": "paxlet-com/willmux", "code": "DIRTY_WORKTREE", "severity": "SEVERITY_CRITICAL", "message": "Dirty worktree"}
        ],
    }
    monag_sample = {
        "observed_at": "2026-11-20T16:56:00Z",
        "agents": [
            {"repository": "paxlet-com/willmux", "agent": "codex", "pid": 4242, "ticket": "ticket-306", "status": "running"}
        ],
    }

    now_us = parse_utc_us("2026-11-20T17:00:00Z")
    with UrtLogStore(tmp_path / "store") as store:
        n = store.append_many(
            [
                *adapt_reflex_analysis(reflex_sample, fallback_ts_us=now_us),
                *adapt_diagit_findings(diagit_sample, fallback_ts_us=now_us),
                *adapt_monag_snapshot(monag_sample, fallback_ts_us=now_us),
            ]
        )
        assert n == 5

        # Insert 1,000 synthetic log events to verify sub-10ms indexed query & brief latency
        bulk = [
            UrtEventRecord(
                event_id=f"bench-{i}",
                kind="log",
                source="monag" if i % 2 == 0 else "diagit",
                urt=UrtTime(at_us=now_us - i * 1_000_000),
                uri=OperationUri.parse(f"proc://bench/worker/step_{i % 5}?repo=bench/repo"),
                inputs=(DataRef(urn=f"urn:uritime:bench:in:{i}"),),
                outputs=(DataRef(urn=f"urn:uritime:bench:out:{i}"),),
                status="failed" if i % 10 == 0 else "succeeded",
                repository="bench/repo",
                summary=f"synthetic benchmark event {i}",
            )
            for i in range(1000)
        ]
        assert store.append_many(bulk) == 1000

        t0 = time.perf_counter()
        brief = store.heyasa_brief(HEYASA, now_us=now_us, window_seconds=3600, repository="paxlet-com/willmux")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert brief["failure_count"] == 3  # 2 reflex failures + diagit critical finding
        assert brief["planned_steps_count"] == 1  # reflex proposal as planned intent
        assert brief["planned_dag_ok"] is True
        assert elapsed_ms < 250.0  # comfortably fast even under host load


def test_failure_brief_matches_full_brief_without_plan_or_audit_queries(tmp_path: Path, monkeypatch) -> None:
    now_us = parse_utc_us("2026-11-25T00:00:00Z")
    records = [
        UrtEventRecord(
            event_id=event_id,
            kind="log",
            source="canary",
            urt=UrtTime(at_us=now_us - offset_us),
            uri=OperationUri.parse(f"proc://taskand/queue/{event_id}"),
            repository=repository,
            status=status,
        )
        for event_id, repository, offset_us, status in (
            ("recent-error", "heyasa/taskand", 1, "failed"),
            ("recent-ok", "heyasa/taskand", 2, "succeeded"),
            ("old-error", "heyasa/taskand", 61_000_000, "failed"),
            ("other-repo", "heyasa/examples", 1, "failed"),
        )
    ]
    with UrtLogStore(tmp_path / "store") as store:
        store.append_many(records)
        bounds = {"now_us": now_us, "window_seconds": 60, "repository": "heyasa/taskand"}
        full = store.heyasa_brief(HEYASA, **bounds)

        def unexpected(*args, **kwargs):
            raise AssertionError("Failure context must not query plans or access audit.")

        monkeypatch.setattr(store, "plan_dag", unexpected)
        monkeypatch.setattr(store, "access_insights", unexpected)
        brief = store.failure_brief(HEYASA, **bounds)

    assert brief["schema"] == "uritime.urtlog.failure-brief/v1"
    assert brief["recent_log_count"] == 2
    assert brief["failure_count"] == 1
    assert brief["failure_op_families"] == [{"op_family": "op/proc/taskand/queue", "failures": 1}]
    assert {**brief, "schema": full["schema"]} == {
        key: full[key] for key in ("schema", "principal", "window", "recent_log_count",
                                   "failure_count", "failure_op_families", "top_failure_hotspots")
    }


def test_outcome_brief_filters_in_flight_records_before_sampling(tmp_path: Path) -> None:
    now_us = parse_utc_us("2026-11-25T00:00:00Z")
    repository = "wellmanifest/polycell"
    uri = OperationUri.parse("proc://polycell/python/invoke")
    starts = [
        UrtEventRecord(
            event_id=f"in-flight-{index}",
            kind="log",
            source="polycell",
            urt=UrtTime(at_us=now_us - index - 1),
            uri=uri,
            repository=repository,
            status="started",
        )
        for index in range(250)
    ]
    outcomes = [
        UrtEventRecord(
            event_id=event_id,
            kind="log",
            source="polycell",
            urt=UrtTime(at_us=now_us - age),
            uri=uri,
            repository=repo,
            status=status,
            sensitivity=sensitivity,
        )
        for event_id, age, repo, status, sensitivity in [
            ("failed", 260, repository, "failed", "internal"),
            ("unknown", 261, repository, "unknown", "internal"),
            ("succeeded", 262, repository, "succeeded", "internal"),
            ("canceled", 263, repository, "canceled", "internal"),
            ("private", 264, repository, "failed", "secret"),
            ("other-repository", 265, "heyasa/taskand", "failed", "internal"),
            ("expired", 61_000_000, repository, "failed", "internal"),
        ]
    ]
    bounds = {"now_us": now_us, "window_seconds": 60, "repository": repository}
    with UrtLogStore(tmp_path / "store", policy=SecurityPolicy(default_on_deny="drop")) as store:
        assert store.append_many(starts + outcomes) == 257
        mixed = store.failure_brief(HEYASA, **bounds)
        terminal = store.outcome_brief(HEYASA, **bounds)

    assert mixed["recent_log_count"] == 250
    assert mixed["failure_count"] == 0
    assert terminal["schema"] == "uritime.urtlog.outcome-brief/v1"
    assert terminal["recent_log_count"] == 4
    assert terminal["failure_count"] == 2
    assert terminal["failure_op_families"] == [{"op_family": "op/proc/polycell/python", "failures": 2}]


def test_dual_mode_plan_and_log_execution_pipeline_with_frameworks(tmp_path: Path) -> None:
    """Prove the exact same UrtEventRecord schema handles both temporal logging and scheduled execution."""
    # Create a real local Paxlet package (`paxlet/0.1` registry + paxlet.json + Python entrypoint)
    paxlet_dir = tmp_path / "paxlets" / "hello"
    paxlet_dir.mkdir(parents=True)
    (paxlet_dir / "hello.py").write_text(
        "import json, sys\np = json.load(sys.stdin)\n"
        "sys.stdout.write(json.dumps({'greeting': f\"Hello, {p['name']}!\", 'source': 'paxlet'}) + '\\n')\n",
        encoding="utf-8",
    )
    (paxlet_dir / "paxlet.json").write_text(
        json.dumps(
            {
                "paxlet": "0.1",
                "identity": {"urn": "urn:paxlet:example:hello", "name": "hello", "version": "1.0.0"},
                "bindings": ["paxlet://example/hello"],
                "actions": {
                    "hello": {
                        "runtime": {"type": "python", "entry": "hello.py"},
                    }
                },
                "permissions": {"filesystem": {"read": [], "write": []}, "network": [], "secrets": []},
            }
        ),
        encoding="utf-8",
    )
    reg_dir = tmp_path / "registry"
    reg_dir.mkdir()
    paxlet_reg = reg_dir / "local.json"
    paxlet_reg.write_text(
        json.dumps(
            {
                "registry": "paxlet/0.1",
                "entries": {
                    "urn:paxlet:example:hello": [{"version": "1.0.0", "uri": "file:../paxlets/hello"}]
                },
            }
        ),
        encoding="utf-8",
    )

    # Create a real dockuri JSON registry & taskand proc-catalog.json
    dockuri_script = tmp_path / "dockuri_prepare.py"
    dockuri_script.write_text(
        "import json, sys\np = json.load(sys.stdin)\n"
        "sys.stdout.write(json.dumps({'name': p['target'].upper()}) + '\\n')\n",
        encoding="utf-8",
    )
    dockuri_reg = tmp_path / "dockuri-registry.json"
    dockuri_reg.write_text(
        json.dumps(
            {
                "operations": [
                    {
                        "uri": "proc://uritime/demo/prepare/1.0.0",
                        "status": "declared",
                        "effects": "pure",
                        "language": "python",
                        "entry": "dockuri_prepare.py",
                    },
                    {
                        "uri": "proc://uritime/demo/danger/1.0.0",
                        "status": "declared",
                        "effects": "write,network",
                        "language": "python",
                        "entry": "dockuri_prepare.py",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    taskand_script = tmp_path / "taskand_publish.py"
    taskand_script.write_text(
        "import json, sys\np = json.load(sys.stdin)\n"
        "sys.stdout.write(json.dumps({'published': True, 'msg': p['greeting']}) + '\\n')\n",
        encoding="utf-8",
    )
    taskand_cat = tmp_path / "proc-catalog.json"
    taskand_cat.write_text(
        json.dumps(
            {
                "procedures": [
                    {
                        "uri": "proc://taskand.dev/orchestrator/publish/v1",
                        "language": "python",
                        "entry": "taskand_publish.py",
                        "effects": ["read"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    catalog = PolyglotUriCatalog()
    assert catalog.load_paxlet_registry(paxlet_reg) >= 2
    assert catalog.load_dockuri_registry(dockuri_reg) == 2
    assert catalog.load_taskand_catalog(taskand_cat) == 1

    # Also verify real system paxlet registry loads cleanly if present on host (read-only)
    host_paxlet_reg = Path("/home/tom/github/dockuri/paxlet/registry/local.json")
    if host_paxlet_reg.is_file():
        host_catalog = PolyglotUriCatalog()
        assert host_catalog.load_paxlet_registry(host_paxlet_reg) >= 1
        resolved_hello = host_catalog.resolve("urn:paxlet:example:hello", strict=True)
        assert resolved_hello.runtime == "paxlet"
        assert resolved_hello.entrypoint is not None and resolved_hello.entrypoint.is_file()

    vault = UrnVault(tmp_path / "vault")
    vault.put("urn:uritime:demo:seed", {"target": "heyasa"}, owner_principal="heyasa")

    with UrtLogStore(tmp_path / "store") as store:
        # 3-step pipeline expressed purely in PLAN DSL statements (same record schema as LOG!):
        # Step 1 (dockuri proc://) -> Step 2 (paxlet urn:paxlet:...) -> Step 3 (taskand:// recurring step=PT300S)
        p1 = parse_dsl_line(
            "PLAN URT(at=2026-11-20T18:00:00Z, range=2026-11-20T18:00:00Z/2026-11-20T18:10:00Z) "
            "URI(proc://uritime/demo/prepare/1.0.0?repo=uritime/urtlog) "
            "URN_IN(urn:uritime:demo:seed) "
            "URN_OUT(urn:uritime:demo:prepared) "
            "STATUS(planned)",
            source="dockuri",
            actor="heyasa",
            owner_principal="heyasa",
        )
        p2 = parse_dsl_line(
            "PLAN URT(at=2026-11-20T18:01:00Z, range=2026-11-20T18:01:00Z/2026-11-20T18:10:00Z) "
            "URI(urn:paxlet:example:hello?repo=uritime/urtlog) "
            "URN_IN(urn:uritime:demo:prepared) "
            "URN_OUT(urn:uritime:demo:greeted) "
            "STATUS(planned)",
            source="paxlet",
            actor="heyasa",
            owner_principal="heyasa",
        )
        p3 = parse_dsl_line(
            "PLAN URT(at=2026-11-20T18:02:00Z, range=2026-11-20T18:02:00Z/2026-11-20T18:10:00Z, step=PT300S) "
            "URI(taskand://orchestrator/publish/v1?repo=uritime/urtlog) "
            "URN_IN(urn:uritime:demo:greeted) "
            "URN_OUT(urn:uritime:demo:published) "
            "STATUS(planned)",
            source="taskand",
            actor="heyasa",
            owner_principal="heyasa",
        )
        # Future step not due yet
        p_future = parse_dsl_line(
            "PLAN URT(at=2026-11-20T19:00:00Z) "
            "URI(urn:paxlet:example:hello?repo=uritime/urtlog) "
            "URN_IN(urn:uritime:demo:prepared) "
            "URN_OUT(urn:uritime:demo:future-out) "
            "STATUS(planned)",
            source="paxlet",
            actor="heyasa",
            owner_principal="heyasa",
        )
        assert store.append_many([p3, p1, p2, p_future]) == 4

        executor = UrtExecutor(store, vault, catalog, allowed_effects=frozenset({"pure", "read"}))
        t_run = parse_utc_us("2026-11-20T18:05:00Z")
        report = executor.run_due(HEYASA, now_us=t_run, repository="uritime/urtlog")
        assert report["ok"] is True
        assert [e["plan_id"] for e in report["executed"]] == [p1.event_id, p2.event_id, p3.event_id]
        assert p_future.event_id in report["deferred"]
        assert len(report["materialized_next_plans"]) == 1

        # Verify actual outputs materialized in UrnVault with verified ni:///sha-256 digests
        raw_out, meta_out = vault.get("urn:uritime:demo:published", HEYASA)
        assert json.loads(raw_out) == {"published": True, "msg": "Hello, HEYASA!"}
        assert meta_out["digest"].startswith("ni:///sha-256;")

        # Verify causal LOG records exist alongside PLAN records in the exact same store
        logs = store.query(HEYASA, kind="log", status="succeeded", repository="uritime/urtlog")
        assert len(logs) == 3
        assert {l["causation_id"] for l in logs} == {p1.event_id, p2.event_id, p3.event_id}
        assert all(l["outputs"][0]["digest"].startswith("ni:///sha-256;") for l in logs)

        # Verify idempotency: running run_due again at the same timestamp executes nothing
        second = executor.run_due(HEYASA, now_us=t_run, repository="uritime/urtlog")
        assert second["ok"] is True
        assert second["executed"] == []

        # Verify recurring plan was scheduled for 18:02 + 300s = 18:07
        remaining_dag = store.plan_dag(HEYASA, repository="uritime/urtlog")
        assert remaining_dag["ok"] is True
        next_times = {s["at"] for s in remaining_dag["steps"]}
        assert "2026-11-20T18:07:00Z" in next_times
        assert "2026-11-20T19:00:00Z" in next_times

        # Verify full lineage spans PLAN + LOG seamlessly from seed -> prepared -> greeted -> published
        lineage = store.trace_lineage("urn:uritime:demo:published", HEYASA)
        assert any(p["kind"] == "log" and p["status"] == "succeeded" for p in lineage["producers"])
        assert len(lineage["upstream_chain"]) >= 3


def test_executor_fail_closed_security_effects_misfire_and_waiting_inputs(tmp_path: Path) -> None:
    policy = SecurityPolicy(
        rules=(
            AclRule(
                target="urn",
                pattern="urn:uritime:secret:*",
                allowed_roles=frozenset({"admin"}),
                min_sensitivity="secret",
                on_deny="redact",
            ),
        )
    )
    vault = UrnVault(tmp_path / "vault", policy=policy)
    vault.put(
        "urn:uritime:secret:key",
        {"k": "secret"},
        sensitivity="secret",
        owner_principal="tom",
        allowed_roles=frozenset({"admin"}),
    )
    vault.put("urn:uritime:public:in", {"v": 1}, sensitivity="public", owner_principal="heyasa")

    catalog = PolyglotUriCatalog()
    catalog.register_python("proc://demo/op/pure", lambda ctx, raw: {"ok": True}, effects=("pure",))
    catalog.register_python("proc://demo/op/write", lambda ctx, raw: {"written": True}, effects=("write",))

    with UrtLogStore(tmp_path / "store", policy=policy) as store:
        # 1. Disallowed effect (`write` not in allowed_effects)
        p_write = parse_dsl_line(
            "PLAN URT(at=2026-11-20T18:00:00Z) URI(proc://demo/op/write) "
            "URN_IN(urn:uritime:public:in) URN_OUT(urn:uritime:out:w) STATUS(planned)",
            owner_principal="heyasa",
        )
        # 2. Expired misfire window (`end` < `now`)
        p_expired = parse_dsl_line(
            "PLAN URT(at=2026-11-20T17:00:00Z, range=2026-11-20T17:00:00Z/2026-11-20T17:05:00Z) "
            "URI(proc://demo/op/pure) URN_IN(urn:uritime:public:in) URN_OUT(urn:uritime:out:exp) STATUS(planned)",
            owner_principal="heyasa",
        )
        # 3. Unauthorized secret URN_IN for HEYASA
        p_secret = parse_dsl_line(
            "PLAN URT(at=2026-11-20T18:00:00Z) URI(proc://demo/op/pure) "
            "URN_IN(urn:uritime:secret:key) URN_OUT(urn:uritime:out:sec) STATUS(planned)",
            owner_principal="heyasa",
        )
        # 4. Missing input artifact -> stays waiting_inputs without failing
        p_wait = parse_dsl_line(
            "PLAN URT(at=2026-11-20T18:00:00Z) URI(proc://demo/op/pure) "
            "URN_IN(urn:uritime:missing:later) URN_OUT(urn:uritime:out:later) STATUS(planned)",
            owner_principal="heyasa",
        )
        store.append_many([p_write, p_expired, p_secret, p_wait])

        executor = UrtExecutor(store, vault, catalog, allowed_effects=frozenset({"pure", "read"}))
        report = executor.run_due(HEYASA, now_us=parse_utc_us("2026-11-20T18:05:00Z"))
        assert report["ok"] is True
        assert report["executed"] == []
        reasons = {f["plan_id"]: f["reason"] for f in report["failed"]}
        assert reasons[p_write.event_id] == "effect_not_allowed"
        assert reasons[p_secret.event_id] == "access_denied_urn_in"
        assert [e["plan_id"] for e in report["expired"]] == [p_expired.event_id]
        assert [w["plan_id"] for w in report["waiting_inputs"]] == [p_wait.event_id]

        # Once missing input arrives in UrnVault, p_wait succeeds cleanly on next tick!
        vault.put("urn:uritime:missing:later", {"arrived": True}, owner_principal="heyasa")
        report2 = executor.run_due(HEYASA, now_us=parse_utc_us("2026-11-20T18:06:00Z"))
        assert [e["plan_id"] for e in report2["executed"]] == [p_wait.event_id]


@pytest.mark.parametrize(
    ("pinned", "changed", "expected"),
    [(True, False, b"original"), (True, True, None), (False, True, b"updated")],
)
def test_executor_binds_input_to_digest_in_plan(tmp_path: Path, pinned: bool, changed: bool, expected: bytes | None) -> None:
    uri = "proc://demo/op/read"
    urn = "urn:uritime:input:for-plan"
    calls = []
    catalog = PolyglotUriCatalog()

    def read_input(_ctx, inputs):
        calls.append(inputs[urn])
        return {"read": True}

    catalog.register_python(uri, read_input, effects=("read",))
    plan = parse_dsl_line(
        f"PLAN URT(at=2026-11-20T18:00:00Z) URI({uri}) URN_IN({urn}) URN_OUT(none) STATUS(planned)",
        owner_principal=HEYASA.principal,
    )
    with UrtClient(tmp_path, source="test") as client:
        stored = client.vault.put(urn, b"original", owner_principal=HEYASA.principal)
        if pinned:
            plan = replace(plan, inputs=(replace(plan.inputs[0], digest=stored.digest),))
        client.store.append(plan)
        if changed:
            client.vault.put(urn, b"updated", owner_principal=HEYASA.principal)

        executor = UrtExecutor(client.store, client.vault, catalog)
        report = executor.run_due(HEYASA, now_us=parse_utc_us("2026-11-20T18:05:00Z"))

        if expected is None:
            assert calls == []
            assert [failure["reason"] for failure in report["failed"]] == ["input_digest_mismatch"]
            assert client.store.settled_plan_statuses()[plan.event_id] == "failed"
        else:
            assert calls == [expected]
            assert [row["plan_id"] for row in report["executed"]] == [plan.event_id]


def test_v2_prefix_trees_in_flight_logs_custody_and_group_access_audit(tmp_path: Path) -> None:
    """Verify O(log N) prefix families, 6-stage lifecycle under constant URI, custody chain, and DENY>ALLOW audit."""
    policy = SecurityPolicy(
        rules=(
            AclRule(
                rule_id="acl:ops-reports",
                target="urn",
                path_prefix="res/uritime/report/",
                allowed_groups=frozenset({"ops", "admin"}),
                denied_groups=frozenset({"external"}),
                min_sensitivity="internal",
                on_deny="drop",
            ),
            AclRule(
                rule_id="acl:trace-admin-only",
                target="urn",
                path_prefix="res/uritime/log/",
                allowed_roles=frozenset({"admin"}),
                allowed_log_types=frozenset({"metric", "checkpoint", "summary", "lifecycle"}),
                min_sensitivity="internal",
                on_deny="redact",
            ),
        )
    )
    ops_user = AccessContext(principal="anna", roles=frozenset({"operator"}), groups=frozenset({"ops"}), max_sensitivity="internal")
    ext_user = AccessContext(principal="mallory", roles=frozenset({"operator"}), groups=frozenset({"ops", "external"}), max_sensitivity="secret")
    sec_admin = AccessContext(principal="tom", roles=frozenset({"admin", "security"}), groups=frozenset({"ops", "admin"}), max_sensitivity="secret")

    with UrtLogStore(tmp_path / "store", policy=policy) as store:
        vault = UrnVault(tmp_path / "vault", policy=policy)
        vault.put(
            "urn:uritime:input:fleet-state",
            {"repos": 31},
            sensitivity="internal",
            owner_principal="tom",
            commissioned_by="user:tom",
            recipients=("group:ops", "heyasa"),
        )

        def analyze_fleet(ctx_payload: dict, raw_in: dict) -> dict:
            # Emit typed in-flight logs under the SAME operation URI, with independent sensitivities!
            ctx_payload["emit_log"]("metric", {"repos_scanned": 31, "elapsed_ms": 14}, sensitivity="internal", summary="scan metric")
            ctx_payload["emit_log"]("trace", {"internal_token": "trace-only"}, sensitivity="secret", summary="debug trace")
            return {"status": "healthy", "repos": 31}

        catalog = PolyglotUriCatalog()
        catalog.register_python("proc://heyasa/fleet/audit/v1", analyze_fleet, effects=("pure",))

        plan = parse_dsl_line(
            "PLAN URT(at=2026-11-20T19:00:00Z) "
            "URI(proc://heyasa/fleet/audit/v1?repo=heyasa/heyasa) "
            "URN_IN(urn:uritime:input:fleet-state) "
            "URN_OUT(urn:uritime:report:fleet-summary) "
            "CUSTODY(commissioned_by=user:tom, recipients=group:ops|heyasa) "
            "STATUS(planned)",
            source="heyasa",
            actor="heyasa",
            owner_principal="tom",
        )
        assert store.append(plan) is True

        executor = UrtExecutor(store, vault, catalog, allowed_effects=frozenset({"pure", "read"}))
        res = executor.run_due(sec_admin, now_us=parse_utc_us("2026-11-20T19:01:00Z"))
        assert res["ok"] is True
        assert len(res["executed"]) == 1
        assert len(res["executed"][0]["in_flight_log_ids"]) == 2

        # 1. Authorized ops group member reads report -> ALLOW audited
        raw, _ = vault.get("urn:uritime:report:fleet-summary", ops_user)
        assert json.loads(raw)["repos"] == 31

        # 2. User in BOTH `ops` and `external` (even with secret clearance!) -> explicit DENY > ALLOW!
        for _ in range(2):
            with pytest.raises(AccessDeniedError):
                vault.get("urn:uritime:report:fleet-summary", ext_user)

        # 3. Verify SQLite uses B-tree index on `op_path` prefix range scan (no full table scan)
        plan_rows = store.conn.execute(
            "EXPLAIN QUERY PLAN SELECT event_id FROM events WHERE op_path >= ? AND op_path < ?",
            ("op/proc/heyasa/", "op/proc/heyasa0"),
        ).fetchall()
        plan_text = " ".join(str(r["detail"]) for r in plan_rows)
        assert "idx_events_op_family_time" in plan_text

        # 4. Logic Tree in Time over prefix family `op/proc/heyasa/`
        tree_admin = store.logic_tree(sec_admin, op_prefix="op/proc/heyasa/")
        assert tree_admin["total_events"] == 7  # PLAN + input_bound + started + 2 in_flight + output_committed + completed
        assert "in_flight:metric" in tree_admin["ascii"]
        assert "in_flight:trace" in tree_admin["ascii"]
        admin_traces = [e for b in tree_admin["branches"].values() for e in b if e["log_type"] == "trace"]
        assert len(admin_traces) == 1 and not admin_traces[0].get("redacted_fields")

        # Non-admin `ops_user` querying `op_prefix` sees `in_flight:metric` while secret `trace` is hidden (oracle protection)!
        tree_ops_op = store.logic_tree(ops_user, op_prefix="op/proc/heyasa/")
        assert "in_flight:metric" in tree_ops_op["ascii"]
        assert "in_flight:trace" not in tree_ops_op["ascii"]

        # Querying by `call_prefix` shows the trace slot only in redacted form (zero secret URN/URI disclosure)
        tree_ops_call = store.logic_tree(ops_user, call_prefix=f"/{plan.event_id}/")
        ops_traces = [e for b in tree_ops_call["branches"].values() for e in b if e["log_type"] == "trace"]
        assert len(ops_traces) == 1
        assert "uri" in (ops_traces[0].get("redacted_fields") or ())
        assert "outputs" in (ops_traces[0].get("redacted_fields") or ())

        # 5. Full Chain of Custody + Access Insights
        custody = store.custody_chain("urn:uritime:report:fleet-summary", sec_admin)
        assert custody["commissioned_by"] == ["user:tom"]
        assert "group:ops" in custody["intended_recipients"]
        assert "anna" in custody["readers_allowed"]
        assert "mallory" in custody["readers_denied"]
        assert len(custody["in_flight_logs"]) == 2

        insights = store.access_insights(sec_admin, deny_threshold=2)
        assert insights["by_decision"].get("ALLOW", 0) >= 2
        assert insights["by_decision"].get("DENY", 0) == 2
        assert any(r["group"] == "external" for r in insights["advisory_recommendations"])


def _catalog_payload(*declarations, issued_us):
    payload = {"schema": "oqllm.poa.catalog/v1", "issuer": "oqllm/proxy", "declarations": list(declarations)}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {
        **payload,
        "revision": "sha256:" + hashlib.sha256(encoded).hexdigest(),
        "issued_at": format_utc_us(issued_us),
        "expires_at": format_utc_us(issued_us + 300_000_000),
    }


def _decl(uri, *, effects=("read",), aliases=()):
    return {
        "uri": uri, "system": "heyasa", "kind": "proc", "desc": "Inspect local status",
        "effects": list(effects), "aliases": list(aliases), "canonical": True,
    }


def test_dockuri_advisory_permissions_do_not_create_an_execution_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uri = "proc://heyasa/backlog/observe/v1"
    legacy_uri = "proc://heyasa/backlog/legacy/v1"
    entrypoint = tmp_path / "observe.py"
    entrypoint.write_text("raise RuntimeError('advisory entry was executed')\n", encoding="utf-8")
    binding = {"entry": entrypoint.name, "effects": ["read"]}
    manifest = tmp_path / "dockuri.json"
    manifest.write_text(json.dumps({"operations": [
        {**binding, "uri": uri, "advisory_permissions": ["assistant"]},
        {**binding, "uri": legacy_uri},
    ]}), encoding="utf-8")
    catalog = PolyglotUriCatalog()
    assert catalog.load_dockuri_registry(manifest) == 2

    now = parse_utc_us("2026-11-21T17:00:00Z")
    monkeypatch.setattr(registry_module, "_utc_now_us", lambda: now)
    payload = _catalog_payload(_decl(uri), _decl(legacy_uri), issued_us=now)
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: payload)

    with UrtClient(tmp_path / "state") as client:
        client.registry.refresh_poa_catalog()
        assert [row["address"] for row in client.registry.decision_candidates(HEYASA, catalog)] == [uri]
        assert client.registry.decision_candidates(AccessContext(principal="unbound"), catalog) == []
        legacy_operator = AccessContext(principal="operator", roles=frozenset({"dockuri:call"}))
        assert [row["address"] for row in client.registry.decision_candidates(legacy_operator, catalog)] == [
            legacy_uri
        ]

        assert catalog.resolve(legacy_uri, strict=True).entrypoint == entrypoint
        with pytest.raises(KeyError):
            catalog.resolve(uri + "?queue=heyasa")
        plan = parse_dsl_line(
            f"PLAN URT(at={format_utc_us(now)}) URI({uri}) URN_IN(none) URN_OUT(none) STATUS(planned)",
            actor=ADMIN.principal,
            owner_principal=ADMIN.principal,
        )
        assert client.store.append(plan)
        outcome = UrtExecutor(client.store, client.vault, catalog).run_due(ADMIN, now_us=now)
        assert outcome["executed"] == []
        assert [failure["reason"] for failure in outcome["failed"]] == ["unregistered_capability"]


@pytest.mark.parametrize("permissions", [None, [], "assistant", [""], [" assistant"], [False]])
def test_dockuri_rejects_malformed_advisory_permissions(tmp_path: Path, permissions) -> None:
    manifest = tmp_path / "dockuri.json"
    manifest.write_text(json.dumps({"operations": [{
        "uri": "proc://heyasa/backlog/observe/v1",
        "advisory_permissions": permissions,
    }]}), encoding="utf-8")
    with pytest.raises(ValueError, match="advisory_permissions"):
        PolyglotUriCatalog().load_dockuri_registry(manifest)


def test_v3_unified_registry_d1_advisor_rest_mcp_and_sdk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify UnifiedRegistry (URI/URL/URN), Liquid D1 advisor, loopback REST API, wellmanifest/mcp, and SDK."""
    import threading
    import urllib.request

    with UrtClient(tmp_path / "state", source="paxlet", repository="dockuri/paxlet") as client:
        # 1. SDK span emits input_bound, started, in_flight, output_committed, completed under constant URI
        with client.span(
            "urn:paxlet:example:hello:hello",
            inputs={"urn:uritime:sdk:in:1": {"name": "Heyasa"}},
            commissioned_by="user:tom",
            executed_by="paxlet:local",
            recipients=("group:ops", "heyasa"),
        ) as sp:
            sp.emit_log("metric", {"latency_ms": 4}, summary="fast hello")
            sp.commit_output("urn:uritime:sdk:out:1", {"message": "Hello, Heyasa!"})

        # Also test direct paxlet/0.1 receipt bridge
        client.emit_paxlet_receipt(
            {
                "receipt": "paxlet/0.1",
                "identity": {"urn": "urn:paxlet:example:hello", "version": "1.0.0"},
                "package_digest": "sha256:abc",
                "action": "hello",
                "input_digest": "sha256:in1",
                "output_digest": "sha256:out1",
                "node": "urn:paxlet:node:test",
                "started_at": "2026-11-20T18:00:00Z",
                "finished_at": "2026-11-20T18:00:01Z",
                "exit_code": 0,
                "granted_secret_names": [],
            }
        )

        # 2. Populate UnifiedRegistry with POA operations + URL service + URN resource
        client.registry.import_poa_registry(
            {
                "version": "1.0.0",
                "operations": [
                    {
                        "uri": "proc://heyasa/planfile/diagnose/v1",
                        "system": "heyasa",
                        "desc": "Inspect Planfile index staleness and 503 root cause",
                        "effects": ["read"],
                        "canonical": True,
                    },
                    {
                        "uri": "proc://dockuri/ops/container/list",
                        "system": "dockuri",
                        "desc": "List running Docker containers",
                        "effects": ["docker:read"],
                        "canonical": True,
                    },
                ],
            }
        )
        client.registry.register_url("http://127.0.0.1:18769", owner="semcod/planfile", system="planfile", description="Planfile HTTP API")
        client.registry.sync_from_store_and_vault(client.store, client.vault)

        uri_hits = client.registry.search(HEYASA, kind="uri", prefix="op/proc/heyasa/")
        assert len(uri_hits) == 1 and uri_hits[0]["address"] == "proc://heyasa/planfile/diagnose/v1"
        url_hits = client.registry.search(HEYASA, kind="url", prefix="url/http/127.0.0.1/")
        assert len(url_hits) == 1
        urn_hits = client.registry.search(HEYASA, kind="urn", prefix="res/uritime/sdk/")
        assert len(urn_hits) >= 2

        assert not uri_hits[0]["available"]
        assert client.registry.export_poa_registry(HEYASA)["total"] == 0
        uri = uri_hits[0]["address"]
        catalog = PolyglotUriCatalog()
        catalog.register_python(uri, lambda c, r: {"healthy": True}, effects=("read",))
        now = registry_module._utc_now_us()
        payload = _catalog_payload(_decl(uri), issued_us=now - 1_000_000)
        monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: payload)
        assert client.registry.refresh_poa_catalog() == payload["revision"]
        poa_export = client.registry.export_poa_registry(HEYASA, catalog=catalog)
        assert poa_export["object"] == "poa.registry"
        assert poa_export["total"] == 1
        assert poa_export["operations"][0]["revision"] == payload["revision"]
        mcp_export = client.registry.export_wellmanifest_mcp_registry(HEYASA)
        assert mcp_export["schema"] == "wellmanifest.mcp/registry/v1"

        # 3. Liquid D1 advisor (deterministic mock transport verifying strict distribution & immutable audit log)
        def fake_d1_post(origin: str, path: str, payload: dict, timeout: float) -> dict:
            assert path == "/v1/decide"
            assert payload["model"] == "d1:2b"
            opts = payload["questions"][0]["options"]
            assert isinstance(opts, dict)
            target_key = next(k for k, desc in opts.items() if "proc://heyasa/planfile/diagnose/v1" in desc)
            probs = {k: 0.0 for k in opts}
            probs[target_key] = 0.88
            probs["NO_MATCH"] = 0.12
            return {"model": "d1:2b", "provider": "ollama", "probabilities": {"selected_operation": probs}}

        advisor = UrtDecisionAdvisor(client.store, client.registry, catalog=catalog, post_json=fake_d1_post)
        verdict = advisor.decide_next_operation(HEYASA, "Diagnose Planfile 503 staleness")
        assert verdict["status"] == "proposed"
        assert verdict["advisory_only"] is True
        assert verdict["execution_allowed"] is False
        assert verdict["selected_uri"] == "proc://heyasa/planfile/diagnose/v1"
        assert verdict["confidence"] == 0.88
        assert verdict["decision_event_id"].startswith("d1-")

        # Reject non-loopback origin and unlisted models fail-closed
        with pytest.raises(ValueError):
            UrtDecisionAdvisor(client.store, client.registry, model="gpt-4o")
        with pytest.raises(ValueError):
            UrtDecisionAdvisor(client.store, client.registry, base_url="https://evil.example")

        # 4. JSON-RPC 2.0 MCP server (`wellmanifest/mcp`: registry_search, task_plan, task_status, urtlog_brief)
        facade = UrtServiceFacade(client.store, client.vault, client.registry, catalog)
        mcp = UrtMcpServer(facade, HEYASA)
        init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp["result"]["serverInfo"]["name"] == "uritime-urtlog"
        tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        assert {"registry_search", "task_plan", "task_execute", "task_status", "urtlog_logic_tree", "urtlog_decide_d1"}.issubset(tool_names)
        search_resp = mcp.handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "registry_search", "arguments": {"kind": "uri", "query": "planfile"}}}
        )
        assert search_resp["result"]["structuredContent"]["count"] == 1
        plan_resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "task_plan",
                    "arguments": {
                        "dsl": "PLAN URT(at=2026-11-20T18:00:00Z) URI(proc://heyasa/planfile/diagnose/v1) URN_IN(none) URN_OUT(urn:uritime:diag:out) STATUS(planned)"
                    },
                },
            }
        )
        assert plan_resp["result"]["structuredContent"]["dag_ok"] is True

        # 5. Loopback REST API server (`/health`, `/v1/poa/registry`, `/v1/logic-tree`, `/v1/brief`)
        srv = build_rest_server(facade, host="127.0.0.1", port=0, default_ctx=HEYASA)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/poa/registry", timeout=5) as r:
                body = json.loads(r.read().decode("utf-8"))
                assert body["object"] == "poa.registry" and body["total"] == 1
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/logic-tree?op_prefix=op/urn/paxlet/", timeout=5) as r:
                body = json.loads(r.read().decode("utf-8"))
                assert body["total_events"] >= 4
        finally:
            srv.shutdown()
            srv.server_close()


def test_catalog_provenance_freshness_conflicts_and_acl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    start = parse_utc_us("2026-11-20T18:00:00Z")
    now = start
    monkeypatch.setattr(registry_module, "_utc_now_us", lambda: now)
    allowed, hidden, ambiguous, mismatch, unknown, unbound, restricted = (
        f"proc://fixture/status/{name}"
        for name in ("allowed", "hidden", "ambiguous", "mismatch", "unknown", "unbound", "restricted")
    )
    # Stored discovery JSON can retain legacy metadata, but it cannot attest to a binding.
    historical = "proc://fixture/status/history"
    snapshot = _catalog_payload(
        _decl(allowed), _decl(hidden), _decl(ambiguous), _decl(mismatch),
        _decl(unknown, effects=("other:read",)), _decl(unbound), _decl(restricted), issued_us=start,
    )
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: snapshot)
    catalog = PolyglotUriCatalog()
    for uri in (allowed, hidden, ambiguous, historical):
        catalog.register_python(uri, lambda ctx, refs: None, effects=("read",))
    catalog.register_python(ambiguous, lambda ctx, refs: {"other": True}, effects=("read",))
    catalog.register_python(mismatch, lambda ctx, refs: None, effects=("write",))
    catalog.register_python(unknown, lambda ctx, refs: None, effects=("other:read",))
    catalog.register_python(
        restricted, lambda ctx, refs: None, effects=("read",), required_permissions=("fixture:observe",),
    )
    policy = SecurityPolicy(rules=[AclRule(target="uri", pattern=hidden, denied_principals=frozenset({"heyasa"}))])
    with UnifiedRegistry(tmp_path, policy=policy) as reg:
        reg.upsert(RegistryEntry(
            "observed-history", "uri", historical, revision="observed", effects=("read",),
            metadata={"issuer": "oqllm/proxy", "revision": snapshot["revision"]},
        ))
        assert reg.search(HEYASA, kind="uri")[0]["address"] == historical
        assert not reg.search(HEYASA, kind="uri", only_available=True)
        reg.refresh_poa_catalog()
        rows = reg.decision_candidates(HEYASA, catalog, allowed_effects=frozenset({"read", "other:read"}))
        assert [row["address"] for row in rows] == [allowed]
        assert reg.decision_candidates(GUEST, catalog) == []
        assert reg.decision_candidates(HEYASA, None) == []
        operator = AccessContext(principal="operator", roles=frozenset({"fixture:observe"}))
        assert restricted in {row["address"] for row in reg.decision_candidates(operator, catalog)}

        with pytest.raises(ValueError, match="revision mismatch"):
            validate_snapshot({**snapshot, "declarations": [_decl(allowed)]}, now)
        collision = _catalog_payload(_decl(allowed, aliases=(hidden,)), _decl(hidden), issued_us=now)
        with pytest.raises(ValueError, match="conflicting"):
            validate_snapshot(collision, now)
        with pytest.raises(ValueError, match="older or conflicts"):
            monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: _catalog_payload(issued_us=start))
            reg.refresh_poa_catalog()

        now = start + 300_000_000
        assert reg.decision_candidates(HEYASA, catalog) == []
        with pytest.raises(ValueError, match="validity"):
            validate_snapshot(snapshot, now)
        replacement = _catalog_payload(issued_us=now)
        monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: replacement)
        reg.refresh_poa_catalog()
        replay = {**snapshot, "issued_at": format_utc_us(now + 1), "expires_at": format_utc_us(now + 300_000_000)}
        now += 1
        monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: replay)
        with pytest.raises(ValueError, match="retired"):
            reg.refresh_poa_catalog()
        assert reg.decision_candidates(HEYASA, catalog) == []


@pytest.mark.parametrize("change", ["removed", "expired"])
def test_d1_rechecks_catalog_after_response(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    now = parse_utc_us("2026-11-20T18:00:00Z")
    monkeypatch.setattr(registry_module, "_utc_now_us", lambda: now)
    uri = "proc://fixture/status/read"
    payload = _catalog_payload(_decl(uri), issued_us=now)
    monkeypatch.setattr(registry_module, "fetch_poa_catalog", lambda _: payload)
    catalog = PolyglotUriCatalog()

    def unexpected_dispatch(ctx, refs):
        pytest.fail("advisory selection dispatched the capability")

    catalog.register_python(uri, unexpected_dispatch, effects=("read",))
    with UrtClient(tmp_path) as client:
        def model(origin, path, request, timeout):
            nonlocal now, payload
            opts = request["questions"][0]["options"]
            assert "op_0" in opts
            if change == "expired":
                now += 300_000_000
            else:
                now += 1_000_000
                payload = _catalog_payload(issued_us=now)
                client.registry.refresh_poa_catalog()
            return {"probabilities": {"selected_operation": {k: float(k == "op_0") for k in opts}}}

        advisor = UrtDecisionAdvisor(client.store, client.registry, catalog=catalog, post_json=model)
        assert advisor.decide_next_operation(HEYASA, "Read status")["reason"] == "empty_registry_candidates"
        client.registry.refresh_poa_catalog()
        result = advisor.decide_next_operation(HEYASA, "Read status")
        assert result["reason"] == "registry_candidate_changed"
        assert result["selected_uri"] is None
        assert result["execution_allowed"] is False and result["executed"] is False



def test_catalog_fetch_uses_only_the_fixed_local_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    requests = []

    class Response:
        status = 302

    class Connection:
        def __init__(self, host, port, *, timeout):
            requests.append((host, port, timeout))

        def request(self, method, path, *, headers):
            requests.append((method, path, headers))

        def getresponse(self):
            return Response()

        def close(self):
            requests.append("closed")

    monkeypatch.setattr(poa_catalog, "HTTPConnection", Connection)
    with pytest.raises(ValueError, match="HTTP 302"):
        poa_catalog.fetch_poa_catalog(2)
    assert requests == [
        ("127.0.0.1", 11437, 2),
        ("GET", "/v1/poa/catalog", {"Accept": "application/json"}),
        "closed",
    ]
