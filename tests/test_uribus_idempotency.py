from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier

import pytest

from urtlog import UriBus, UrtLogStore, event_journal
from urtlog.dsl import OperationUri, UrtEventRecord, UrtTime
from urtlog.retention import compact_store
from urtlog.uribus_idempotency import UriBusIdempotency

READ_STATUS = OperationUri.parse('proc://example/service/status')


def _plan(name, *, idem_id='shared-key', digest='same-input'):
    return UrtEventRecord(
        event_id=f'plan-{name}', kind='intent', source='uribus', uri=READ_STATUS, urt=UrtTime(at_us=1),
        status='planned', stage='commissioned', metadata={'idem_id': idem_id, 'input_digest': digest},
    )


def _log(plan):
    return UrtEventRecord(
        event_id=f'log-{plan.event_id}', kind='log', source='uribus', uri=READ_STATUS, urt=UrtTime(at_us=2),
        status='succeeded', causation_id=plan.event_id,
        metadata={**plan.metadata, 'receipt': {'status': 'succeeded', 'result': {'ready': True}}},
    )


def test_only_one_store_connection_claims_the_key(tmp_path):
    barrier = Barrier(2)

    def claim(store, plan):
        barrier.wait(timeout=5)
        return UriBusIdempotency(store).claim(plan)

    with UrtLogStore(tmp_path) as left, UrtLogStore(tmp_path) as right, ThreadPoolExecutor(2) as executor:
        plans = [_plan('left'), _plan('right')]
        futures = [executor.submit(claim, store, plan) for store, plan in zip((left, right), plans)]
        acquired, waiting = sorted((future.result(timeout=10) for future in futures), key=lambda claim: claim.status)
        assert acquired.status == 'acquired'
        assert waiting.status == 'in_progress'
        assert waiting.plan_event_id == acquired.plan_event_id
        winner = next(plan for plan in plans if plan.event_id == acquired.plan_event_id)
        receipt_log = _log(winner)
        assert left.verify_chain()['links'] == 1
        with pytest.raises(ValueError, match='No matching running'):
            UriBusIdempotency(right).finish(_log(next(plan for plan in plans if plan != winner)))
        assert left.verify_chain()['links'] == 1
        UriBusIdempotency(left).finish(receipt_log)
        replay = UriBusIdempotency(right).claim(_plan('retry'))
        assert replay.status == 'replayed'
        assert replay.receipt == receipt_log.metadata['receipt']
        assert UriBusIdempotency(right).claim(_plan('different', digest='different-input')).status == 'conflict'
        assert left.verify_chain()['links'] == 2


def test_pre_upgrade_receipt_remains_replayable_after_many_later_events(tmp_path):
    with UrtLogStore(tmp_path) as store:
        store.conn.execute('DROP TABLE uribus_idempotency')
        store.conn.execute('DROP INDEX idx_events_uribus_idem_key')
        bus = UriBus(store)
        bus.register_handler(READ_STATUS.raw, lambda args, env: {'ready': True})
        old_receipt = bus.call(READ_STATUS, idempotency_key='old-key')
        log = store.get_record(old_receipt['log_event_id'])
        filler = [
            replace(log, event_id=f'filler-{idx}', causation_id=None, metadata={})
            for idx in range(501)
        ]
        assert store.append_many(filler) == len(filler)
        bus.close()

    with UrtLogStore(tmp_path) as store:
        retry_plan = _plan('retry', idem_id=log.metadata['idem_id'], digest=log.metadata['input_digest'])
        replay = UriBusIdempotency(store).claim(retry_plan)
        assert replay.status == 'replayed'
        assert replay.receipt == old_receipt
        assert store.get_record(retry_plan.event_id) is None


def test_planned_key_is_promoted_once_and_survives_pruned_receipt(tmp_path):
    with UrtLogStore(tmp_path) as store:
        keys = UriBusIdempotency(store)
        initial = _plan('initial')
        assert keys.claim(initial, plan_only=True).status == 'planned'
        assert keys.claim(_plan('plan-retry'), plan_only=True).plan_event_id == initial.event_id
        promoted = keys.claim(_plan('dispatch'))
        assert (promoted.status, promoted.plan_event_id) == ('acquired', initial.event_id)
        keys.finish(_log(initial))
        store.append(replace(_log(initial), event_id='retained', source='other', metadata={}))
        compact_store(store, max_events=1, preserve_sources=(), vacuum=False)

    with UrtLogStore(tmp_path) as store:
        keys = UriBusIdempotency(store)
        expired = keys.claim(_plan('latest'))
        assert (expired.status, expired.plan_event_id) == ('expired', initial.event_id)
        assert store.get_record('plan-latest') is None


def test_failed_journal_stage_rolls_back_terminal_claim(tmp_path, monkeypatch):
    def fail(*args):
        raise OSError('journal unavailable')

    with UrtLogStore(tmp_path) as store:
        keys = UriBusIdempotency(store)
        plan = _plan('initial')
        assert keys.claim(plan).status == 'acquired'
        log = _log(plan)
        with monkeypatch.context() as patch:
            patch.setattr(event_journal, 'stage_append', fail)
            with pytest.raises(OSError, match='journal unavailable'):
                keys.finish(log)
        assert store.get_record(log.event_id) is None
        assert keys.claim(_plan('retry')).status == 'in_progress'
        keys.finish(log)
        assert keys.claim(_plan('after-finish')).receipt == log.metadata['receipt']
        assert store.verify_chain()['ok']
