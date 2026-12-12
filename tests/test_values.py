from __future__ import annotations

import math

from urtlog.values import as_number


def test_as_number_coerces_numbers_and_numeric_strings():
    assert as_number(3) == 3.0
    assert as_number(3.5) == 3.5
    assert as_number("4.25") == 4.25
    assert as_number("-1") == -1.0


def test_as_number_refuses_bools_and_non_numbers():
    assert as_number(True) is None
    assert as_number(False) is None
    assert as_number(None) is None
    assert as_number("not-a-number") is None
    assert as_number(object()) is None
    assert math.isnan(as_number("nan"))
