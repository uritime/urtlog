"""Conformal set-size calibration and DeepSeek reasoning escalation for UriBus drift triage.

Stdlib-only. The fatigue of a small local D1 (``d1:2b``) advisor is mitigated by
two independent, advisory-only stages:

1. A finite-sample split-conformal threshold (:func:`split_conformal_quantile`)
   turns the D1 nonconformity scores into a calibrated prediction set
   (:func:`build_conformal_set`). A singleton set is a confident, cheap accept.
2. An ambiguous or abstaining set may be escalated to a loopback DeepSeek
   reasoning model (:func:`escalate_drift_to_deepseek`) whose output stays
   advisory-only and never grants execution authority.

Neither stage writes history, mutates state, or authorizes action.
"""
from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from typing import Any

__all__ = [
    "DEFAULT_ABSTENTION_LABELS",
    "build_conformal_set",
    "escalate_drift_to_deepseek",
    "split_conformal_quantile",
]

DEFAULT_ABSTENTION_LABELS: frozenset[str] = frozenset({"CLARIFY", "NO_MATCH", "PLAN_REQUIRED"})

_BASELINE_Q_HAT = 0.35
_ESCALATION_PATH = "/v1/chat/completions"
_ESCALATION_SYSTEM_PROMPT = (
    "You are a terse drift-triage advisor. Reply with a single strict JSON object "
    '{"selected_option": <one of the provided candidate_options>, "rationale": <brief string>} '
    "and nothing else. You are advisory-only; you must not invent options."
)


def split_conformal_quantile(
    calibration_scores: Sequence[float] | None,
    alpha: float = 0.10,
) -> float:
    """Return the finite-sample split-conformal quantile of ``calibration_scores``.

    The split-conformal threshold is the empirical ``ceil((n + 1) * (1 - alpha))``-th
    smallest nonconformity score (1-indexed). When that rank exceeds ``n`` the
    threshold saturates at the maximum possible nonconformity (``1.0``). The result
    is clamped to ``[0.0, 1.0]``. An absent or empty calibration set falls back to
    the conservative baseline ``0.35`` so callers never crash on cold start.
    """
    if calibration_scores is None:
        return _BASELINE_Q_HAT
    scores = [float(s) for s in calibration_scores]
    n = len(scores)
    if n == 0:
        return _BASELINE_Q_HAT
    try:
        alpha_f = float(alpha)
    except (TypeError, ValueError):
        alpha_f = 0.10
    alpha_f = min(1.0, max(0.0, alpha_f))

    rank = math.ceil((n + 1) * (1.0 - alpha_f))
    rank = max(rank, 1)
    if rank > n:
        return 1.0
    ordered = sorted(scores)
    return min(1.0, max(0.0, ordered[rank - 1]))


def build_conformal_set(
    probabilities: Mapping[str, float],
    q_hat: float,
    *,
    abstention_labels: AbstractSet[str] = DEFAULT_ABSTENTION_LABELS,
) -> dict[str, Any]:
    """Build a calibrated prediction set from D1 option probabilities.

    An option is retained when its nonconformity ``1 - p`` is at or below
    ``q_hat``. The set is ordered by descending probability. A singleton set whose
    single member is not an abstention label is treated as a confident D1 accept;
    every other shape escalates.
    """
    threshold = float(q_hat)
    included: list[tuple[str, float]] = []
    for label, prob in probabilities.items():
        p = float(prob)
        if (1.0 - p) <= threshold:
            included.append((str(label), p))
    included.sort(key=lambda item: (-item[1], item[0]))
    prediction_set = [label for label, _ in included]
    escalate = not (len(prediction_set) == 1 and prediction_set[0] not in abstention_labels)
    cascade_route = "escalate_deepseek_1017" if escalate else "d1_singleton"
    return {
        "q_hat": threshold,
        "prediction_set": prediction_set,
        "set_size": len(prediction_set),
        "escalate": escalate,
        "cascade_route": cascade_route,
    }


def _extract_json_object(content: str) -> dict[str, Any]:
    text = str(content).strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.strip()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise TypeError("escalation response must be a JSON object")
    return data


def escalate_drift_to_deepseek(
    *,
    scope_uri: str,
    drift_signals: Sequence[Mapping[str, Any]],
    candidate_options: Sequence[str],
    base_url: str = "http://127.0.0.1:11437",
    model: str = "deepseek-v4.1-flash-1017",
    max_tokens: int = 512,
    timeout_s: float = 20.0,
    post_json: Callable[[str, str, dict[str, Any], float], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Ask a loopback DeepSeek reasoning model to pick one narrowed drift option.

    The endpoint is strictly validated as a bare loopback HTTP origin. Payload
    contents are secret-scanned fail-closed before any network send. Reasoning
    models require a floor of 512 output tokens, so ``max_tokens`` is raised to at
    least ``512``. Every transport or parsing failure fails open to the first
    candidate (or ``CLARIFY``) with ``advisory_only``/``grants_authority`` intact.
    """
    from .approval_receipts import assert_secret_free
    from .decision import _post_loopback_json, _validate_loopback_origin

    origin = _validate_loopback_origin(base_url)
    bounded_max_tokens = max(512, int(max_tokens))

    candidates = [str(opt) for opt in candidate_options]
    signals = list(drift_signals)
    assert_secret_free(signals, "drift_signals")

    drift_codes = [str(d.get("code") or "") for d in signals if isinstance(d, Mapping)][:12]
    compact_payload: dict[str, Any] = {
        "scope_uri": str(scope_uri)[:160],
        "drift_codes": drift_codes,
        "candidate_options": candidates,
    }
    assert_secret_free(compact_payload, "escalation_payload")

    request_payload: dict[str, Any] = {
        "model": model,
        "max_tokens": bounded_max_tokens,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": _ESCALATION_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(compact_payload, sort_keys=True, ensure_ascii=False)},
        ],
    }
    send = post_json if post_json is not None else _post_loopback_json
    try:
        reply = send(origin, _ESCALATION_PATH, request_payload, float(timeout_s))
        choices = reply.get("choices") if isinstance(reply, Mapping) else None
        content = choices[0]["message"]["content"]  # type: ignore[index]
        decision = _extract_json_object(content)
        selected = str(decision["selected_option"])
        if selected not in candidates:
            raise ValueError(f"escalation selected unknown option: {selected}")
        rationale = str(decision.get("rationale") or "")[:500]
    except (OSError, TimeoutError, ValueError, KeyError, TypeError) as exc:  # fail-open advisory
        return {
            "status": "fallback",
            "model": model,
            "selected_option": candidates[0] if candidates else "CLARIFY",
            "reason": f"deepseek_unavailable:{type(exc).__name__}",
            "max_tokens": bounded_max_tokens,
            "advisory_only": True,
            "grants_authority": False,
        }

    return {
        "status": "escalated",
        "model": model,
        "selected_option": selected,
        "rationale": rationale,
        "max_tokens": bounded_max_tokens,
        "advisory_only": True,
        "grants_authority": False,
    }
