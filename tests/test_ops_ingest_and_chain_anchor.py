"""Tests for orphan chain anchoring, Koru/FixPlesk ingestion adapters, and health alerts."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from urtlog import (
    Custody,
    OperationUri,
    UrtEventRecord,
    UrtLogStore,
    UrtTime,
    chain,
    ops_ingest,
)
from urtlog.cli import main as cli_main


def _sample_record(eid: str, *, source: str = "test", kind: str = "log", status: str = "succeeded",
                   causation_id: str | None = None, seq_offset: int = 0) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=eid,
        kind=kind,
        source=source,
        urt=UrtTime(at_us=1_795_000_000_000_000 + seq_offset),
        uri=OperationUri.parse("proc://example/op/run"),
        status=status,
        causation_id=causation_id,
        summary=f"sample {eid}",
        custody=Custody(commissioned_by="user:test", executed_by="test"),
    )


class OpsIngestAndChainAnchorTest(unittest.TestCase):
    def test_anchor_orphaned_prefix_repairs_missing_pre_retention_links(self):
        with TemporaryDirectory() as tmp, UrtLogStore(tmp) as store:
            for i in range(1, 6):
                store.append(_sample_record(f"ev-{i}", seq_offset=i))
            with store._event_connection() as conn, store._event_transaction(conn):
                conn.execute("DELETE FROM events WHERE event_id IN ('ev-1', 'ev-2')")
            broken = store.verify_chain()
            self.assertFalse(broken["ok"])
            self.assertEqual(broken["problems"][0]["code"], "URTLOG-CHAIN-RECORD-MISSING")
            self.assertEqual(broken["problems"][0]["chain_seq"], 1)

            dry = ops_ingest.anchor_store_orphans(store, dry_run=True, now_us=1_797_000_000_000_000)
            self.assertFalse(dry["anchored"])
            self.assertEqual(dry["orphaned_links"], 2)
            self.assertEqual((dry["first_chain_seq"], dry["last_chain_seq"]), (1, 2))
            self.assertFalse(store.verify_chain()["ok"])

            applied = ops_ingest.anchor_store_orphans(store, dry_run=False, now_us=1_797_000_000_000_000)
            self.assertTrue(applied["anchored"])
            self.assertEqual(applied["orphaned_links"], 2)
            self.assertTrue(applied["verify"]["ok"], applied["verify"])
            self.assertEqual(applied["verify"]["anchored_gaps"], 1)
            self.assertEqual(applied["verify"]["expired_archives"], 1)

    def test_koru_and_fixplesk_ingest_idempotent_with_ip6_urn_labels(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            runs_dir = root / "runs"
            (runs_dir / "run-aaa").mkdir(parents=True)
            (runs_dir / "run-aaa" / "events.jsonl").write_text(
                "\n".join([
                    json.dumps({"at": "2026-12-13T10:00:00Z", "seq": 1, "run_id": "run-aaa", "phase": "staging", "data": {"mode": "branch"}}),
                    json.dumps({"at": "2026-12-13T10:01:00Z", "seq": 2, "run_id": "run-aaa", "phase": "refused", "data": {"code": "verify_failed"}}),
                ]) + "\n",
                encoding="utf-8",
            )
            fix_file = root / "fixplesk.jsonl"
            fix_rec = _sample_record("fix-1", source="fixplesk", status="active").to_dict()
            fix_file.write_text(
                "\n".join([
                    json.dumps(fix_rec),
                    json.dumps({"uri": "proc://fixplesk/security/probe", "status": "succeeded", "summary": "probe ok", "at": "2026-12-13T10:02:00Z"}),
                ]) + "\n",
                encoding="utf-8",
            )
            state_dir = root / "state"
            ip6 = "fd7a:115c:a1e0::b401:e4db"
            self.assertEqual(cli_main(["--state", str(state_dir), "ingest", "--source", "koru", "--file", str(runs_dir), "--location-ip6", ip6]), 0)
            self.assertEqual(cli_main(["--state", str(state_dir), "ingest", "--source", "koru", "--file", str(runs_dir), "--location-ip6", ip6]), 0)
            self.assertEqual(cli_main(["--state", str(state_dir), "ingest", "--source", "fixplesk", "--file", str(fix_file), "--location-ip6", ip6]), 0)

            with UrtLogStore(state_dir) as store, store._event_connection() as conn:
                koru_rows = conn.execute("SELECT event_id, status, summary FROM events WHERE source='koru' ORDER BY at_us").fetchall()
                self.assertEqual(len(koru_rows), 2)
                self.assertEqual([r[1] for r in koru_rows], ["started", "failed"])
                fix_rows = conn.execute("SELECT event_id, status FROM events WHERE source='fixplesk' ORDER BY at_us").fetchall()
                self.assertEqual(len(fix_rows), 2)
                loc_urns = conn.execute("SELECT urn FROM event_urns WHERE direction='out' AND urn=?", (f"urn:uritime:loc:ip6:{ip6}",)).fetchall()
                self.assertEqual(len(loc_urns), 4)
                self.assertTrue(chain.verify(conn)["ok"])

    def test_collect_health_alerts_distinguishes_settled_vs_unsettled_plans(self):
        with TemporaryDirectory() as tmp, UrtLogStore(tmp) as store:
            # Settled PLAN + LOG pair in uribus should NOT count as unsettled.
            store.append(_sample_record("uribus-plan-1", source="uribus", kind="intent", status="planned", seq_offset=1))
            store.append(_sample_record("uribus-log-1", source="uribus", kind="log", status="succeeded", causation_id="uribus-plan-1", seq_offset=2))
            healthy = ops_ingest.collect_store_health_alerts(store, location_ip6="fd7a:115c:a1e0::b401:e4db")
            self.assertTrue(healthy["ok"])
            self.assertEqual(healthy["metrics"]["uribus_planned_total"], 1)
            self.assertEqual(healthy["metrics"]["uribus_unsettled_plans"], 0)

            # Unsettled plan + failed evaluator + stuck started should fire alerts with IPv6/URN labels.
            store.append(_sample_record("uribus-plan-2", source="uribus", kind="intent", status="planned", seq_offset=3))
            store.append(_sample_record("eval-fail-1", source="operation-evaluator", status="failed", seq_offset=4))
            store.append(_sample_record("hey-start-1", source="heyasa.willman", status="started", seq_offset=5))
            alerting = ops_ingest.collect_store_health_alerts(
                store, max_eval_failed=0, max_heyasa_started=0, max_unsettled_plans=0, location_ip6="fd7a:115c:a1e0::b401:e4db",
            )
            self.assertFalse(alerting["ok"])
            codes = {a["code"] for a in alerting["alerts"]}
            self.assertEqual(codes, {"EVAL-FAILED-BACKLOG", "HEYASA-WILLMAN-STARTED", "URIBUS-UNSETTLED-PLANS"})
            self.assertTrue(all(a["location_ip6"] == "fd7a:115c:a1e0::b401:e4db" for a in alerting["alerts"]))
            self.assertEqual(cli_main(["--state", tmp, "health-alerts", "--max-unsettled-plans", "0"]), 2)
            self.assertEqual(cli_main(["--state", tmp, "health-alerts", "--max-unsettled-plans", "0", "--no-fail"]), 0)

    def test_fixplesk_ingest_normalizes_sensor_warning_and_failed_statuses(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fix_file = root / "uribus.jsonl"
            sensor_warn = _sample_record("fix-sensor-warn", source="fixplesk-security-sensor", kind="sensor", status="ok").to_dict()
            sensor_warn["status"] = "warning"
            sensor_fail = _sample_record("fix-sensor-fail", source="fixplesk-security-sensor", kind="sensor", status="ok").to_dict()
            sensor_fail["status"] = "failed"
            intent_plan = _sample_record("fix-intent-1", source="fixplesk-security-sensor", kind="intent", status="planned").to_dict()
            fix_file.write_text(
                "\n".join([json.dumps(sensor_warn), json.dumps(sensor_fail), json.dumps(intent_plan)]) + "\n",
                encoding="utf-8",
            )
            records = ops_ingest.adapt_fixplesk_uribus_jsonl(fix_file, location_ip6="fd7a:115c:a1e0::b401:e4db")
            self.assertEqual([(r.event_id, r.kind, r.status) for r in records], [
                ("fix-sensor-warn", "sensor", "degraded"),
                ("fix-sensor-fail", "sensor", "alert"),
                ("fix-intent-1", "intent", "planned"),
            ])
            self.assertEqual(records[0].metadata.get("raw_status"), "warning")
            self.assertEqual(records[1].metadata.get("raw_status"), "failed")

    def test_supervisor_ingest_idempotent_handles_receipts_and_tail_limit(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            sup_file = root / "supervisor-events.jsonl"
            lines = [
                json.dumps({
                    "schema": "uritime.urtlog.record/v2",
                    "kind": "log",
                    "stage": "completed",
                    "status": "succeeded",
                    "actor": "subactor:supervisor",
                    "action": "supervisor.subactor.observed",
                    "uri": "proc://subactor/supervisor/event/subactor.observed",
                    "timestamp": "2026-12-13T10:00:00Z",
                    "host": "nvidia",
                    "details": {"eventId": "evt-1", "type": "subactor.observed", "source": "subactor-supervisor", "project": "local-project"},
                }),
                json.dumps({
                    "schema": "uritime.urtlog.record/v2",
                    "kind": "log",
                    "stage": "completed",
                    "status": "succeeded",
                    "actor": "subactor:supervisor",
                    "action": "supervisor.supervisor.assessed",
                    "uri": "proc://subactor/supervisor/event/supervisor.assessed",
                    "timestamp": "2026-12-13T10:01:00Z",
                    "host": "nvidia",
                    "details": {"eventId": "evt-2", "type": "supervisor.assessed", "source": "subactor-supervisor", "project": "local-project"},
                }),
                json.dumps({
                    "schema": "wellmanifest.service-update-receipt/v1",
                    "kind": "log",
                    "actor": "subactor:supervisor",
                    "serviceId": "subactor.supervisor",
                    "status": "promoted",
                    "unit": "subactor-supervisor.service",
                    "verifiedAt": "2026-12-13T10:02:00Z",
                    "targetSha": "aad09a853e14b244d4c5f64325f66ce0411e4a91",
                    "attestationKind": "autonomous-validator-proof",
                }),
                json.dumps({
                    "schema": "wellmanifest.service-update-receipt/v1",
                    "kind": "log",
                    "actor": "subactor:supervisor",
                    "serviceId": "subactor.supervisor",
                    "status": "rejected",
                    "unit": "subactor-supervisor.service",
                    "verifiedAt": "2026-12-13T10:03:00Z",
                    "targetSha": "cf5d2b6770e8786b1a45905fe0a4684a966a5ed2",
                    "code": "attestation_missing",
                }),
                json.dumps({
                    "schema": "uritime.urtlog.record/v2",
                    "kind": "log",
                    "stage": "completed",
                    "status": "failed",
                    "actor": "subactor:supervisor",
                    "action": "supervisor.ci.pipeline_failed",
                    "uri": "proc://subactor/supervisor/event/ci.pipeline_failed",
                    "timestamp": "2026-12-13T10:04:00Z",
                    "host": "nvidia",
                    "details": {"eventId": "evt-5", "type": "ci.pipeline_failed", "source": "subactor-supervisor", "project": "local-project"},
                }),
            ]
            sup_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ip6 = "fd7a:115c:a1e0::b401:e4db"
            tail_records = ops_ingest.adapt_supervisor_events_jsonl(sup_file, location_ip6=ip6, limit=2)
            self.assertEqual(len(tail_records), 2)
            self.assertTrue(tail_records[0].event_id.startswith("sup-receipt-"))
            self.assertEqual(tail_records[0].status, "rejected")
            self.assertEqual(tail_records[1].event_id, "sup-evt-5")
            self.assertEqual(tail_records[1].status, "failed")

            state_dir = root / "state"
            self.assertEqual(cli_main(["--state", str(state_dir), "--principal", "subactor:supervisor", "ingest", "--source", "supervisor", "--file", str(sup_file), "--location-ip6", ip6]), 0)
            self.assertEqual(cli_main(["--state", str(state_dir), "--principal", "subactor:supervisor", "ingest", "--source", "supervisor", "--file", str(sup_file), "--location-ip6", ip6]), 0)

            with UrtLogStore(state_dir) as store, store._event_connection() as conn:
                rows = conn.execute("SELECT event_id, status, stage FROM events WHERE source='subactor-supervisor' ORDER BY at_us").fetchall()
                self.assertEqual(len(rows), 5)
                self.assertEqual([r[1] for r in rows], ["succeeded", "succeeded", "deployed", "rejected", "failed"])
                loc_urns = conn.execute("SELECT urn FROM event_urns WHERE direction='out' AND urn=?", (f"urn:uritime:loc:ip6:{ip6}",)).fetchall()
                self.assertEqual(len(loc_urns), 5)
                self.assertTrue(chain.verify(conn)["ok"])
                alerts = ops_ingest.collect_health_alerts(conn, location_ip6=ip6)
                self.assertEqual(alerts["metrics"]["supervisor_events"], 5)

    def test_koru_and_fixplesk_directory_discovery_finds_workspace_and_recovery_streams(self):
        with TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            koru_run = workspace / "org" / "repo" / ".koru" / "runs" / "run-ws-1"
            koru_run.mkdir(parents=True)
            (koru_run / "events.jsonl").write_text(
                json.dumps({"at": "2026-12-14T10:00:00Z", "seq": 1, "run_id": "run-ws-1", "phase": "succeeded"}) + "\n",
                encoding="utf-8",
            )
            worktree_run = workspace / "org" / "repo" / ".worktrees" / "wt-1" / ".koru" / "runs" / "run-wt"
            worktree_run.mkdir(parents=True)
            (worktree_run / "events.jsonl").write_text(
                json.dumps({"at": "2026-12-14T10:00:00Z", "seq": 1, "run_id": "run-wt", "phase": "succeeded"}) + "\n",
                encoding="utf-8",
            )

            recovery_dir = workspace / "semcod" / "fixplesk" / ".subactor" / "recovery"
            recovery_dir.mkdir(parents=True)
            fix_rec = _sample_record("fix-ws-1", source="cotutorial", status="succeeded").to_dict()
            (recovery_dir / "sample.uribus.jsonl").write_text(json.dumps(fix_rec) + "\n", encoding="utf-8")

            ip6 = "fd7a:115c:a1e0::b401:e4db"
            koru_recs = ops_ingest.adapt_koru_events_jsonl(workspace, location_ip6=ip6)
            self.assertEqual([r.run_id for r in koru_recs], ["run-ws-1"])

            fix_recs = ops_ingest.adapt_fixplesk_uribus_jsonl(workspace, location_ip6=ip6)
            self.assertEqual([(r.event_id, r.source) for r in fix_recs], [("fix-ws-1", "fixplesk")])

            state_dir = workspace / "state"
            self.assertEqual(cli_main(["--state", str(state_dir), "ingest", "--source", "koru", "--file", str(workspace), "--location-ip6", ip6]), 0)
            self.assertEqual(cli_main(["--state", str(state_dir), "ingest", "--source", "fixplesk", "--file", str(workspace), "--location-ip6", ip6]), 0)
            with UrtLogStore(state_dir) as store:
                health = ops_ingest.collect_store_health_alerts(store, location_ip6=ip6)
                self.assertEqual(health["metrics"]["koru_events"], 1)
                self.assertEqual(health["metrics"]["fixplesk_events"], 1)
                self.assertTrue(health["ok"])

    def test_fixplesk_ingest_normalizes_pentest_log_event_statuses_and_timestamps(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pentest_file = root / "events.jsonl"
            pentest_file.write_text(
                "\n".join([
                    json.dumps({
                        "schema": "wellmanifest.pentest/log-event/v1",
                        "seq": 1,
                        "timestamp": "2026-12-13T20:19:06Z",
                        "event_type": "audit.start",
                        "target_id": "ecosystem",
                        "control": "PT-009",
                        "status": "INFO",
                    }),
                    json.dumps({
                        "schema": "wellmanifest.pentest/log-event/v1",
                        "seq": 2,
                        "timestamp": "2026-12-13T20:19:11Z",
                        "event_type": "target.finding",
                        "target_id": "cybermysz-pl",
                        "control": "PT-001",
                        "status": "WARN",
                    }),
                    json.dumps({
                        "schema": "wellmanifest.pentest/log-event/v1",
                        "seq": 3,
                        "timestamp": "2026-12-13T20:19:12Z",
                        "event_type": "target.finding",
                        "target_id": "cybermysz-pl",
                        "control": "PT-002",
                        "status": "FAIL",
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            recs = ops_ingest.adapt_fixplesk_uribus_jsonl(pentest_file, location_ip6="fd7a:115c:a1e0::b401:e4db")
            self.assertEqual([(r.status, r.uri.raw, r.metadata.get("raw_status")) for r in recs], [
                ("succeeded", "proc://fixplesk/pentest/audit.start", "INFO"),
                ("degraded", "proc://fixplesk/pentest/target.finding", "WARN"),
                ("failed", "proc://fixplesk/pentest/target.finding", "FAIL"),
            ])
            self.assertEqual(recs[0].urt.at_us, 1_797_193_146_000_000)
            self.assertIn("PT-009", recs[0].summary)
