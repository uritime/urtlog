"""Expiry of retention archives (--archive-keep-days) keeps the remaining chain verifiable."""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from urtlog import ops_ingest
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.retention import compact_store, main
from urtlog.store import UrtLogStore

T0 = 1_700_000_000_000_000
HOUR = 3_600_000_000
DAY = 24 * HOUR


def _rec(name: str, at_us: int) -> UrtEventRecord:
    return UrtEventRecord(
        event_id=name, kind="log", source="test", urt=UrtTime(at_us=at_us),
        uri=OperationUri.parse("proc://svc/proc/act"), status="succeeded", summary=name,
    )


def _twelve_hour_cycles(store: UrtLogStore, cycles: int, *, per_cycle: int = 3, archive_keep_days=None):
    """Append events every 12 h and run the 12-hour retention after each batch."""
    reports = []
    for cycle in range(cycles):
        now = T0 + cycle * 12 * HOUR
        for i in range(per_cycle):
            store.append(_rec(f"ev-{cycle:02d}-{i}", now - (per_cycle - i) * HOUR))
        reports.append(compact_store(
            store, keep_days=0.5, archive_keep_days=archive_keep_days, now_us=now, vacuum=False,
        ))
    return reports


def _archives(state: Path) -> list[Path]:
    return sorted((state / "archive").glob("*.jsonl.gz"))


def test_twelve_hour_retention_with_three_day_archive_expiry(tmp_path):
    store = UrtLogStore(tmp_path)
    reports = _twelve_hour_cycles(store, 12, archive_keep_days=3)

    assert sum(r.archives_expired for r in reports) > 0
    kept = _archives(tmp_path)
    assert 0 < len(kept) <= 7  # cycles created in [now - 3 days, now]
    oldest = min(int(p.name.split("-")[1]) for p in kept)
    assert oldest >= T0 + 11 * 12 * HOUR - 3 * DAY
    verification = store.verify_chain()
    assert verification["ok"], verification
    assert verification["expired_archives"] == sum(r.archives_expired for r in reports)
    assert verification["anchored_gaps"] >= 1

    store.append(_rec("after-expiry", T0 + 7 * DAY))
    assert store.verify_chain()["ok"]


def test_expired_checkpoints_drop_their_id_tombstones(tmp_path):
    store = UrtLogStore(tmp_path)
    _twelve_hour_cycles(store, 8, archive_keep_days=1)
    conn = store.conn
    expired = [r[0] for r in conn.execute("SELECT checkpoint_seq FROM event_chain_expired")]
    assert expired
    placeholders = ",".join("?" for _ in expired)
    assert conn.execute(
        f"SELECT count(*) FROM archived_event_ids WHERE checkpoint_seq IN ({placeholders})", expired
    ).fetchone()[0] == 0
    assert conn.execute(
        f"SELECT count(*) FROM event_chain_checkpoints WHERE seq IN ({placeholders})", expired
    ).fetchone()[0] == 0


def test_checkpoint_holding_the_head_is_never_expired(tmp_path):
    store = UrtLogStore(tmp_path)
    for i in range(3):
        store.append(_rec(f"ev-{i}", T0 + i * HOUR))
    head = store.verify_chain()["head"]
    compact_store(store, keep_days=0.5, now_us=T0 + 2 * DAY, vacuum=False)  # archives every event

    report = compact_store(store, archive_keep_days=1, now_us=T0 + 10 * DAY, vacuum=False)

    assert report.archives_expired == 0
    assert len(_archives(tmp_path)) == 1
    assert store.verify_chain()["head"] == head
    store.append(_rec("next", T0 + 10 * DAY))
    assert store.verify_chain()["ok"]


def test_interleaved_live_link_between_expired_runs_verifies(tmp_path):
    store = UrtLogStore(tmp_path)
    store.append(_rec("old-1", T0))
    store.append(_rec("late-but-recent", T0 + 5 * DAY))  # stays live between two expired links
    store.append(_rec("old-2", T0 + HOUR))
    compact_store(store, keep_days=0.5, now_us=T0 + DAY, vacuum=False)
    store.append(_rec("new", T0 + 5 * DAY))

    report = compact_store(store, archive_keep_days=1, now_us=T0 + 5 * DAY, vacuum=False)

    assert report.archives_expired == 1
    assert not _archives(tmp_path)
    verification = store.verify_chain()
    assert verification["ok"], verification
    assert verification["anchored_gaps"] == 2


def test_tampered_archive_is_reported_and_kept(tmp_path):
    store = UrtLogStore(tmp_path)
    _twelve_hour_cycles(store, 3)
    victim = _archives(tmp_path)[0]
    victim.write_bytes(gzip.compress(b'{"chain_seq":1}\n'))

    report = compact_store(store, archive_keep_days=0.25, now_us=T0 + 3 * DAY, vacuum=False)

    assert victim.is_file()
    assert [p["code"] for p in report.archive_problems] == ["URTLOG-CHAIN-ARCHIVE-DIGEST"]


def test_dry_run_counts_without_deleting(tmp_path):
    store = UrtLogStore(tmp_path)
    _twelve_hour_cycles(store, 6)
    before = _archives(tmp_path)

    report = compact_store(store, archive_keep_days=1, now_us=T0 + 4 * DAY, dry_run=True)

    assert report.archives_expired > 0 and report.archive_bytes_freed > 0
    assert _archives(tmp_path) == before
    assert store.conn.execute("SELECT count(*) FROM event_chain_expired").fetchone()[0] == 0


def test_cli_accepts_archive_keep_days_alone(tmp_path, capsys):
    store = UrtLogStore(tmp_path)
    _twelve_hour_cycles(store, 6)
    store.close()

    assert main(["--state", str(tmp_path), "--archive-keep-days", "0.001", "--no-vacuum"]) == 0

    out = json.loads(capsys.readouterr().out)
    assert out["archives_expired"] >= 1
    with UrtLogStore(tmp_path) as reopened:
        assert reopened.verify_chain()["ok"]


@pytest.mark.parametrize("value", [0, -1, float("nan"), True])
def test_archive_keep_days_rejects_invalid_values(tmp_path, value):
    store = UrtLogStore(tmp_path)
    with pytest.raises(ValueError, match="archive_keep_days"):
        compact_store(store, archive_keep_days=value)


def test_store_created_before_expiry_tables_existed(tmp_path):
    store = UrtLogStore(tmp_path)
    _twelve_hour_cycles(store, 6)
    store.conn.execute("DROP TABLE event_chain_expired")
    store.conn.execute("DROP TABLE event_chain_anchors")
    store.conn.commit()
    store.close()

    with UrtLogStore(tmp_path) as reopened:  # existing stores skip the schema script
        assert reopened.verify_chain()["ok"]
        report = compact_store(reopened, archive_keep_days=1, now_us=T0 + 4 * DAY, vacuum=False)
        assert report.archives_expired > 0
        verification = reopened.verify_chain()
        assert verification["ok"], verification
        assert verification["expired_archives"] == report.archives_expired


def test_orphan_anchor_audit_row_does_not_collide_with_expired_checkpoint(tmp_path):
    store = UrtLogStore(tmp_path)
    for i in range(5):
        store.append(_rec(f"ev-{i}", T0 + i * HOUR))
    with store._event_connection() as conn, store._event_transaction(conn):
        conn.execute("DELETE FROM events WHERE event_id IN ('ev-0', 'ev-1')")
    applied = ops_ingest.anchor_store_orphans(store, dry_run=False, now_us=T0 + DAY)
    assert applied["anchored"]
    assert applied["verify"]["ok"], applied["verify"]

    compact_store(store, keep_days=0.5, now_us=T0 + 2 * DAY, vacuum=False)
    store.append(_rec("new", T0 + 2 * DAY + HOUR))
    report = compact_store(store, archive_keep_days=1, now_us=T0 + 10 * DAY, vacuum=False)

    assert report.archives_expired == 1
    verification = store.verify_chain()
    assert verification["ok"], verification
    audit = store.conn.execute(
        "SELECT checkpoint_seq FROM event_chain_expired WHERE archive_path LIKE 'orphan-prefix://%'"
    ).fetchone()
    assert audit is not None and audit[0] < 0


def test_expiry_renumbers_existing_orphan_audit_sequence_collision(tmp_path):
    store = UrtLogStore(tmp_path)
    for i in range(3):
        store.append(_rec(f"ev-{i}", T0 + i * HOUR))
    compact_store(store, keep_days=0.5, now_us=T0 + DAY, vacuum=False)
    store.append(_rec("new", T0 + 2 * DAY))
    cp = store.conn.execute("SELECT seq FROM event_chain_checkpoints ORDER BY seq LIMIT 1").fetchone()[0]
    store.conn.execute(
        "INSERT INTO event_chain_expired VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (cp, T0, T0, 0, 0, 0, "orphan-prefix://urtlog/seq-0-0", "0" * 64),
    )
    store.conn.commit()

    report = compact_store(store, archive_keep_days=1, now_us=T0 + 10 * DAY, vacuum=False)

    assert report.archives_expired == 1
    rows = dict(store.conn.execute("SELECT checkpoint_seq, archive_path FROM event_chain_expired").fetchall())
    assert rows[cp].endswith(".jsonl.gz")
    audit_seqs = [seq for seq, path in rows.items() if path.startswith("orphan-prefix://")]
    assert len(audit_seqs) == 1 and audit_seqs[0] < 0
    verification = store.verify_chain()
    assert verification["ok"], verification
