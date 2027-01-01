"""Verify that indexing and textual replay agree with the integer clock."""

from datetime import datetime, timedelta, timezone

import pytest

from urtlog.dsl import UrtTime, format_utc_us, parse_dsl_line, parse_utc_us, time_prefix_path


@pytest.mark.parametrize(
    "us",
    [0, 249, -249, 999_999, -1, 1_000_001, -1_000_001, 2**53 - 1, -(2**53 - 1)],
)
def test_time_prefix_and_instant_match_epoch(us):
    dt = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=us)
    assert parse_utc_us(dt.isoformat()) == us
    assert parse_utc_us(format_utc_us(us)) == us
    assert time_prefix_path(us) == dt.strftime("t/%Y/%m/%d/%H/%M/%S.%f")
    assert UrtTime.from_urt_uri(UrtTime(at_us=us).to_urt_uri()).at_us == us


def test_offset_and_required_timezone():
    assert parse_utc_us("1970-01-01T01:00:00.000249+01:00") == 249
    assert format_utc_us(0) == "1970-01-01T00:00:00Z"
    assert format_utc_us(100_000) == "1970-01-01T00:00:00.1Z"
    with pytest.raises(ValueError, match="requires explicit"):
        parse_utc_us("1970-01-01T00:00:00.000249")


def test_adjacent_event_slots_remain_distinct_after_dsl_replay():
    values = (248, 249, 250, 2**53 - 2, 2**53 - 1)
    records = [
        parse_dsl_line(
            f"SENSOR URT(at={format_utc_us(us)}) URI(proc://serviceradar/catalog/query/service) "
            "URN_IN(none) URN_OUT(none) STATUS(ok)"
        )
        for us in values
    ]
    assert tuple(record.urt.at_us for record in records) == values
    keys = [record.urt.time_path for record in records]
    assert keys == sorted(set(keys))


def test_anchored_interval_preserves_all_three_values():
    value = UrtTime(at_us=249, start_us=-249, end_us=2**53 - 1, anchor="sensor")
    assert UrtTime.from_urt_uri(value.to_urt_uri()) == value
