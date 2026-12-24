"""Tests for lossless UrtTime URI serialization, parsing, and portable metadata (UL-04)."""
from __future__ import annotations

import pytest

from urtlog.dsl import UrtTime


BASE_US = 1_798_036_200_000_000  # 2026-12-23T14:30:00Z


def test_instant_and_interval_exact_format_and_roundtrip() -> None:
    instant = UrtTime(BASE_US)
    assert instant.to_urt_uri() == "urt:v1:instant:2026-12-23T14:30:00Z"
    assert UrtTime.from_urt_uri(instant.to_urt_uri()) == instant

    interval = UrtTime(BASE_US, start_us=BASE_US - 5_000_000, end_us=BASE_US)
    assert interval.to_urt_uri() == "urt:v1:interval:2026-12-23T14:29:55Z/2026-12-23T14:30:00Z"
    assert UrtTime.from_urt_uri(interval.to_urt_uri()) == interval

    zero_interval = UrtTime(BASE_US, start_us=BASE_US, end_us=BASE_US)
    assert zero_interval.to_urt_uri() == "urt:v1:interval:2026-12-23T14:30:00Z/2026-12-23T14:30:00Z"
    assert UrtTime.from_urt_uri(zero_interval.to_urt_uri()) == zero_interval


def test_interval_preserves_distinct_at_us_microseconds_and_tzid() -> None:
    interval = UrtTime(
        at_us=BASE_US - 2_500_000 + 123_456,
        start_us=BASE_US - 5_000_000,
        end_us=BASE_US,
        tzid="Europe/Warsaw",
    )
    uri = interval.to_urt_uri()
    assert "at=2026-12-23T14:29:57.623456Z" in uri
    assert "tz=Europe%2FWarsaw" in uri
    assert UrtTime.from_urt_uri(uri) == interval


def test_rate_preserves_step_with_and_without_range() -> None:
    point_rate = UrtTime(BASE_US, step_seconds=1)
    assert point_rate.urt_kind == "rate"
    assert point_rate.to_urt_uri() != UrtTime(BASE_US).to_urt_uri()
    assert point_rate.to_urt_uri() == "urt:v1:rate:2026-12-23T14:30:00Z/PT1S"
    assert UrtTime.from_urt_uri(point_rate.to_urt_uri()) == point_rate

    ranged_rate = UrtTime(
        at_us=BASE_US - 1_000_000,
        start_us=BASE_US - 60_000_000,
        end_us=BASE_US,
        step_seconds=10,
        tzid="UTC",
    )
    assert ranged_rate.urt_kind == "rate"
    uri = ranged_rate.to_urt_uri()
    assert uri.startswith("urt:v1:rate:2026-12-23T14:29:00Z/2026-12-23T14:30:00Z/PT10S")
    assert UrtTime.from_urt_uri(uri) == ranged_rate

    negative_rate = UrtTime(BASE_US, step_seconds=-5)
    assert negative_rate.urt_kind == "rate"
    assert negative_rate.to_urt_uri() == "urt:v1:rate:2026-12-23T14:30:00Z/-PT5S"
    assert UrtTime.from_urt_uri(negative_rate.to_urt_uri()) == negative_rate


def test_relative_preserves_anchor_at_range_step_and_tzid() -> None:
    simple = UrtTime(BASE_US, anchor="template")
    assert simple.urt_kind == "relative"
    assert simple.to_urt_uri() != UrtTime(BASE_US).to_urt_uri()
    assert UrtTime.from_urt_uri(simple.to_urt_uri()) == simple

    complex_rel = UrtTime(
        at_us=BASE_US + 500_000,
        start_us=BASE_US - 3_000_000,
        end_us=BASE_US + 3_000_000,
        step_seconds=2,
        anchor="boot/stage 1?x=y&z=1",
        tzid="America/New_York",
    )
    uri = complex_rel.to_urt_uri()
    assert uri.startswith("urt:v1:relative:boot%2Fstage%201%3Fx%3Dy%26z%3D1?")
    assert UrtTime.from_urt_uri(uri) == complex_rel


def test_half_interval_rejected() -> None:
    with pytest.raises(ValueError, match="both start_us and end_us"):
        UrtTime(BASE_US, start_us=BASE_US - 1_000_000).to_urt_uri()
    with pytest.raises(ValueError, match="both start_us and end_us"):
        UrtTime(BASE_US, end_us=BASE_US).to_urt_uri()


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "http://example.com/2026-12-23T14:30:00Z",
        "urt:v2:instant:2026-12-23T14:30:00Z",
        "urt:v1:unknown:2026-12-23T14:30:00Z",
        "urt:v1:instant:2026-12-23T14:30:00",
        "urt:v1:instant:2026-12-23T14:30:00Z?extra=1",
        "urt:v1:instant:2026-12-23T14:30:00Z?tz=",
        "urt:v1:instant:2026-12-23T14:30:00Z?tz=UTC&tz=UTC",
        "urt:v1:interval:2026-12-23T14:30:00Z",
        "urt:v1:interval:2026-12-23T14:30:00Z/2026-12-23T14:29:59Z",
        "urt:v1:rate:2026-12-23T14:30:00Z/PT0S",
        "urt:v1:rate:2026-12-23T14:30:00Z",
        "urt:v1:rate:2026-12-23T14:30:00Z/2026-12-23T14:29:00Z/PT1S",
        "urt:v1:relative:?at=2026-12-23T14:30:00Z",
        "urt:v1:relative:sensor",
        "urt:v1:relative:sensor?at=2026-12-23T14:30:00Z&range=2026-12-23T14:30:00Z/2026-12-23T14:29:00Z",
        "urt:v1:relative:sensor?at=2026-12-23T14:30:00Z&step=bad",
    ],
)
def test_from_urt_uri_rejects_invalid_inputs(bad_uri: str) -> None:
    with pytest.raises(ValueError):
        UrtTime.from_urt_uri(bad_uri)


def test_to_portable_dict_stringifies_epochs_and_records_clock_metadata() -> None:
    obs_us = BASE_US + 250_000
    t = UrtTime(BASE_US, start_us=BASE_US - 5_000_000, end_us=BASE_US, step_seconds=1)
    portable = t.to_portable_dict(
        observed_at_us=obs_us,
        clock_source="ptp",
        clock_quality="synced",
        precision="microsecond",
        monotonic_seq=42,
    )
    assert portable["at_us_str"] == str(BASE_US)
    assert portable["start_us_str"] == str(BASE_US - 5_000_000)
    assert portable["end_us_str"] == str(BASE_US)
    assert portable["observed_at_us"] == obs_us
    assert portable["observed_at_us_str"] == str(obs_us)
    assert portable["observed_at"] == "2026-12-23T14:30:00.25Z"
    assert portable["clock_source"] == "ptp"
    assert portable["clock_quality"] == "synced"
    assert portable["precision"] == "microsecond"
    assert portable["monotonic_seq"] == 42
    assert portable["urt_uri"] == t.to_urt_uri()
    assert "at_us_str" not in t.to_dict()

    with pytest.raises(ValueError, match="precision"):
        t.to_portable_dict(precision="picosecond")
    with pytest.raises(ValueError, match="monotonic_seq"):
        t.to_portable_dict(monotonic_seq=-1)
    with pytest.raises(ValueError, match="observed_at_us"):
        t.to_portable_dict(observed_at_us=True)  # type: ignore[arg-type]
