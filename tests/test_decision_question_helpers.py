"""Unit tests for decomposed _normalize_decision_question helpers."""

from __future__ import annotations

import pytest

from urtlog.decision import (
    _normalize_choice_mapping,
    _normalize_choice_options,
    _normalize_choice_sequence,
    _normalize_decision_question,
    _normalize_noul_mapping,
    _normalize_noul_options,
    _normalize_noul_sequence,
    _noul_key,
    _parse_decision_question_header,
)


def test_parse_header_and_prompt_truncation() -> None:
    qid, qtype, prompt = _parse_decision_question_header(
        {"id": " q1 ", "question": "Proceed?"},
        set(),
    )
    assert (qid, qtype, prompt) == ("q1", "choice", "Proceed?")

    for bad in (
        "not-a-mapping",
        {"id": "", "question": "Proceed?"},
        {"id": "q1", "type": "unknown", "question": "Proceed?"},
        {"id": "q1", "question": "   "},
        {"id": "seen", "question": "Proceed?"},
    ):
        with pytest.raises(ValueError):
            _parse_decision_question_header(bad, {"seen"})

    normalized, expected = _normalize_decision_question(
        {"id": "q_long", "type": "noul", "question": "x" * 700},
        set(),
    )
    assert len(normalized["question"]) == 600
    assert normalized["options"] == ["true", "false"]
    assert expected == {"true", "false"}


def test_noul_helpers() -> None:
    assert _noul_key(True) == "true"
    assert _noul_key(False) == "false"
    assert _noul_key(" true ") == "true"
    assert _noul_key(None) == ""

    assert _normalize_noul_options("n1", None) == (["true", "false"], {"true", "false"})
    mapped, expected = _normalize_noul_options("n2", {True: "yes " * 100, False: ""})
    assert isinstance(mapped, dict)
    assert len(mapped["true"]) == 240
    assert mapped["false"] == "false"
    assert expected == {"true", "false"}

    seq, _ = _normalize_noul_options("n3", (True, " false "))
    assert seq == ["true", "false"]

    with pytest.raises(ValueError):
        _normalize_noul_mapping("n_bad", {"true": "a", "yes": "b"})
    with pytest.raises(ValueError):
        _normalize_noul_mapping("n_dup", {True: "a", "true": "b"})
    with pytest.raises(ValueError):
        _normalize_noul_sequence("n_int", [1, 0])
    with pytest.raises(ValueError):
        _normalize_noul_sequence("n_dup", ["true", "true"])
    with pytest.raises(ValueError):
        _normalize_noul_options("n_type", 123)


def test_choice_and_score_helpers() -> None:
    mapped, expected = _normalize_choice_mapping("c1", {"a": "desc " * 100, "b": ""}, 64)
    assert len(mapped["a"]) == 240
    assert mapped["b"] == "b"
    assert expected == {"a", "b"}

    seq, seq_exp = _normalize_choice_sequence("s1", ("1", 2, 3.5), 10)
    assert seq == ["1", "2", "3.5"]
    assert seq_exp == {"1", "2", "3.5"}

    with pytest.raises(ValueError):
        _normalize_choice_options("s_too_many", "score", list(range(11)))
    with pytest.raises(ValueError):
        _normalize_choice_options("c_too_many", "choice", [f"o{i}" for i in range(65)])
    with pytest.raises(ValueError):
        _normalize_choice_sequence("c_bool", [True, "no"], 64)
    with pytest.raises(ValueError):
        _normalize_choice_sequence("c_dup", ["a", "a"], 64)
    with pytest.raises(ValueError):
        _normalize_choice_mapping("c_empty", {"": "x", "b": "y"}, 64)
    with pytest.raises(ValueError):
        _normalize_choice_options("c_bad_type", "choice", "abc")

    normalized, exp = _normalize_decision_question(
        {"id": "s_ok", "type": "score", "question": "Rate", "options": [1, 2, 3]},
        set(),
    )
    assert normalized["options"] == ["1", "2", "3"]
    assert exp == {"1", "2", "3"}
