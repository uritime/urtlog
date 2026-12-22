"""Fast, fail-closed decision advisor using local Liquid AI D1 (`d1:2b` / `d1-ultra`) over URTLog + UnifiedRegistry.

Key invariants (aligned with `heyasa/resource_decisions.py` & `subllm/decisions.py`):
- Literal loopback HTTP origin only (no environment proxy, no redirects, no silent fallback to chat models).
- Exhaustive decision model allowlist (`d1:2b`, `d1-ultra`).
- Mandatory abstention choices (`NO_MATCH`, `CLARIFY`, `PLAN_REQUIRED`).
- Strict probability distribution validation (`sum(p) ≈ 1.0`, unique winner).
- Model selection is strictly ADVISORY — never grants execution authority; every decision is logged as an
  immutable `LOG` record (`log_type="audit"`) in `UrtLogStore` for full traceability.
"""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
import time
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .adapters import PolyglotUriCatalog
from .dsl import Custody, DataRef, OperationUri, UrtEventRecord, UrtTime
from .registry import UnifiedRegistry
from .security import AccessContext
from .store import UrtLogStore

DECISION_MODELS = frozenset({"d1:2b", "d1-ultra"})
SUPPORTED_QUESTION_TYPES = frozenset({"choice", "score", "noul"})


def _current_model(model: str) -> str:
    """Map old caller settings to the supported role before any dispatch."""
    return "d1:2b" if model.strip().lower() in {"d1:3b", "d1-3b"} else model


def d1_model() -> str:
    """Default local decision model; override with URTLOG_D1_MODEL (must stay in DECISION_MODELS)."""
    return _current_model(os.getenv("URTLOG_D1_MODEL", "d1:2b"))


def oqllm_origin() -> str:
    """Loopback oqllm origin for /v1/decide; override with URTLOG_OQLLM_URL."""
    return os.getenv("URTLOG_OQLLM_URL", "http://127.0.0.1:11437")


def ollama_origin() -> str:
    """Loopback Ollama origin for /v1/systemone; override with URTLOG_OLLAMA_URL."""
    return os.getenv("URTLOG_OLLAMA_URL", "http://127.0.0.1:11434")
ABSTENTION_OPTIONS: dict[str, str] = {
    "NO_MATCH": "None of the registered operations match the current goal or evidence.",
    "CLARIFY": "Critical input or ownership evidence is missing; ask or inspect before acting.",
    "PLAN_REQUIRED": "A multi-step governed PLAN DAG is required instead of a single operation.",
}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("Decision HTTP redirects are forbidden")


def _validate_loopback_origin(base_url: str) -> str:
    url = urlsplit(base_url.strip())
    if (
        url.scheme != "http"
        or url.username is not None
        or url.password is not None
        or url.path not in ("", "/")
        or url.query
        or url.fragment
        or url.port == 0
    ):
        raise ValueError(f"decision endpoint must be a bare loopback HTTP origin: {base_url}")
    host = "127.0.0.1" if url.hostname == "localhost" else url.hostname
    if not host or not ipaddress.ip_address(host).is_loopback:
        raise ValueError(f"decision endpoint must be loopback: {base_url}")
    authority = f"[{host}]" if ":" in host else host
    return f"http://{authority}" + (f":{url.port}" if url.port else "")


def _post_loopback_json(origin: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    req = Request(
        origin + path,
        data=json.dumps(payload, allow_nan=False, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("decision response exceeds 1 MiB")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("decision response must be a JSON object")
    return data


def _validate_probabilities(dist: Any, expected_options: set[str]) -> dict[str, float]:
    if not isinstance(dist, dict) or set(dist) != expected_options:
        raise ValueError("decision probability keys do not match expected options")
    out: dict[str, float] = {}
    for k, v in dist.items():
        if type(v) not in (int, float) or not math.isfinite(v) or not 0.0 <= float(v) <= 1.0:
            raise ValueError(f"invalid probability for {k}: {v}")
        out[k] = float(v)
    if abs(sum(out.values()) - 1.0) > 0.01:
        raise ValueError(f"probabilities do not sum to 1.0 (sum={sum(out.values()):.4f})")
    return out


def _parse_decision_question_header(item: Any, seen_ids: set[str]) -> tuple[str, str, str]:
    if not isinstance(item, Mapping):
        raise ValueError("each question must be an object mapping")
    qid = str(item.get("id") or "").strip()
    qtype = str(item.get("type") or "choice").strip()
    prompt = str(item.get("question") or "").strip()
    if not qid or qtype not in SUPPORTED_QUESTION_TYPES or not prompt or qid in seen_ids:
        raise ValueError(
            "each question requires a unique id, supported type ('choice', 'score', 'noul'), and non-empty question"
        )
    return qid, qtype, prompt


def _noul_key(raw_value: Any) -> str:
    if isinstance(raw_value, bool):
        return "true" if raw_value else "false"
    return str(raw_value or "").strip()


def _normalize_noul_mapping(qid: str, raw_opts: Mapping[Any, Any]) -> dict[str, str]:
    cleaned_noul: dict[str, str] = {}
    for raw_key, raw_desc in raw_opts.items():
        key = _noul_key(raw_key)
        if not key or key in cleaned_noul:
            raise ValueError(f"question {qid!r} contains an empty or duplicate option key")
        cleaned_noul[key] = str(raw_desc or key)[:240]
    if len(cleaned_noul) != 2 or set(cleaned_noul) != {"true", "false"}:
        raise ValueError(f"question {qid!r} must supply options ['true', 'false']")
    return cleaned_noul


def _normalize_noul_sequence(qid: str, raw_opts: list[Any] | tuple[Any, ...]) -> list[str]:
    noul_list: list[str] = []
    for raw_opt in raw_opts:
        if not isinstance(raw_opt, (str, bool)):
            raise ValueError(f"question {qid!r} must supply options ['true', 'false']")
        key = _noul_key(raw_opt)
        if not key or key in noul_list:
            raise ValueError(f"question {qid!r} must supply options ['true', 'false']")
        noul_list.append(key)
    if len(noul_list) != 2 or set(noul_list) != {"true", "false"}:
        raise ValueError(f"question {qid!r} must supply options ['true', 'false']")
    return noul_list


def _normalize_noul_options(qid: str, raw_opts: Any) -> tuple[dict[str, str] | list[str], set[str]]:
    if raw_opts is None:
        return ["true", "false"], {"true", "false"}
    if isinstance(raw_opts, Mapping):
        return _normalize_noul_mapping(qid, raw_opts), {"true", "false"}
    if isinstance(raw_opts, (list, tuple)):
        return _normalize_noul_sequence(qid, raw_opts), {"true", "false"}
    raise ValueError(f"question {qid!r} must supply options ['true', 'false']")


def _normalize_choice_mapping(
    qid: str,
    raw_opts: Mapping[Any, Any],
    max_opts: int,
) -> tuple[dict[str, str], set[str]]:
    if not 2 <= len(raw_opts) <= max_opts:
        raise ValueError(f"question {qid!r} must supply 2..{max_opts} options")
    cleaned_map: dict[str, str] = {}
    for raw_key, raw_desc in raw_opts.items():
        key = str(raw_key or "").strip()
        if not key or key in cleaned_map:
            raise ValueError(f"question {qid!r} contains an empty or duplicate option key")
        cleaned_map[key] = str(raw_desc or key)[:240]
    return cleaned_map, set(cleaned_map)


def _normalize_choice_sequence(
    qid: str,
    raw_opts: list[Any] | tuple[Any, ...],
    max_opts: int,
) -> tuple[list[str], set[str]]:
    if not 2 <= len(raw_opts) <= max_opts:
        raise ValueError(f"question {qid!r} must supply 2..{max_opts} options")
    cleaned_list: list[str] = []
    seen_opts: set[str] = set()
    for raw_opt in raw_opts:
        if isinstance(raw_opt, bool) or not isinstance(raw_opt, (str, int, float)):
            raise ValueError(f"question {qid!r} contains an invalid option value")
        key = str(raw_opt).strip()
        if not key or key in seen_opts:
            raise ValueError(f"question {qid!r} contains an empty or duplicate option key")
        seen_opts.add(key)
        cleaned_list.append(key[:240])
    return cleaned_list, seen_opts


def _normalize_choice_options(
    qid: str,
    qtype: str,
    raw_opts: Any,
) -> tuple[dict[str, str] | list[str], set[str]]:
    max_opts = 10 if qtype == "score" else 64
    if isinstance(raw_opts, Mapping):
        return _normalize_choice_mapping(qid, raw_opts, max_opts)
    if isinstance(raw_opts, (list, tuple)):
        return _normalize_choice_sequence(qid, raw_opts, max_opts)
    raise ValueError(f"question {qid!r} must supply 2..{max_opts} options")


def _normalize_decision_question(item: Any, seen_ids: set[str]) -> tuple[dict[str, Any], set[str]]:
    """Validate and normalize a bounded D1 decision question (`choice`, `score`, or `noul`)."""
    qid, qtype, prompt = _parse_decision_question_header(item, seen_ids)
    raw_opts = item.get("options")
    if qtype == "noul":
        normalized_opts, expected = _normalize_noul_options(qid, raw_opts)
    else:
        normalized_opts, expected = _normalize_choice_options(qid, qtype, raw_opts)
    return {"id": qid, "type": qtype, "question": prompt[:600], "options": normalized_opts}, expected


def _system_one_2b(post, origin, payload, timeout):
    """Adapt validated URTLog questions to llama.cpp's native System One protocol."""
    spec = {}
    for q in payload["questions"]:
        kind, opts = q["type"], q["options"]
        question = {"type": kind, "instructions": q["question"]}
        if kind == "choice":
            question["criteria"] = opts if isinstance(opts, dict) else {k: k for k in opts}
        elif kind == "score":
            question["criteria"] = list(opts.values()) if isinstance(opts, dict) else opts
        spec[q["id"]] = question
    state = payload["state"]
    body = {"model": "d1:2b", "state": state if isinstance(state, str) else json.dumps(
        state, sort_keys=True, ensure_ascii=False, allow_nan=False), "questions": spec}
    response = post(origin, "/v1/systemone", body, timeout)
    if not isinstance(response, Mapping) or response.get("model") != "d1:2b" or response.get("error"):
        raise ValueError("unexpected System One provider response")
    answers = response.get("answers")
    if not isinstance(answers, Mapping) or set(answers) != set(spec):
        raise ValueError("wrong System One question set")
    distributions = {}
    for q in payload["questions"]:
        name, kind, opts = q["id"], q["type"], q["options"]
        item = answers[name]
        if not isinstance(item, Mapping) or item.get("type") != kind:
            raise ValueError("wrong System One answer type")
        if kind == "noul":
            value = item.get("noul")
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError("invalid noul probability")
            scores = {"true": value, "false": 1 - value}
        elif kind == "score":
            raw = _validate_probabilities(item.get("probabilities"), {str(i) for i in range(len(opts))})
            scores = {key: raw[str(i)] for i, key in enumerate(opts)}
        else:
            scores = _validate_probabilities(item.get("probabilities"), set(opts))
            if scores.get(item.get("choice")) != max(scores.values()):
                raise ValueError("choice disagrees with scores")
        distributions[name] = scores
    return {"probabilities": distributions}


class UrtDecisionAdvisor:
    """Grounded decision advisor combining `UrtLogStore` brief + `UnifiedRegistry` + local Liquid AI D1."""

    def __init__(
        self,
        store: UrtLogStore,
        registry: UnifiedRegistry,
        *,
        catalog: PolyglotUriCatalog | None = None,
        allowed_effects: frozenset[str] = frozenset({"pure", "read"}),
        include_mutating_proposals: bool = False,
        model: str | None = None,
        transport: str = "oqllm",  # "oqllm" (/v1/decide) | "ollama-systemone" (/v1/systemone)
        base_url: str | None = None,
        post_json: Callable[[str, str, dict[str, Any], float], dict[str, Any]] | None = None,
    ) -> None:
        model = _current_model(model or d1_model())
        if model not in DECISION_MODELS:
            raise ValueError(f"unsupported local decision model '{model}'; allowed: {sorted(DECISION_MODELS)}")
        if transport not in {"oqllm", "ollama-systemone"}:
            raise ValueError(f"unsupported decision transport: {transport}")
        configured = os.environ.get("URTLOG_D1_2B_URL")
        if model == "d1:2b" and configured is not None:
            pinned = _validate_loopback_origin(configured)
            if base_url and _validate_loopback_origin(base_url) != pinned:
                raise ValueError("d1:2b endpoint differs from the configured origin")
            base_url, transport = pinned, "ollama-systemone"
        self.store = store
        self.registry = registry
        self.catalog = catalog
        self.allowed_effects = allowed_effects
        self.include_mutating_proposals = bool(include_mutating_proposals)
        self.model = model
        self.transport = transport
        default_url = oqllm_origin() if transport == "oqllm" else ollama_origin()
        self.origin = _validate_loopback_origin(base_url or default_url)
        if model == "d1:2b" and urlsplit(self.origin).port in {11433, 18862}:
            raise ValueError("d1:2b requires an OQLLM gateway, not a private backend")
        self._post_json = post_json if post_json is not None else _post_loopback_json

    def _request_decision(self, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        if self.model == "d1:2b" and self.transport == "ollama-systemone":
            return _system_one_2b(self._post_json, self.origin, payload, timeout)
        reply = self._post_json(self.origin, "/v1/decide", payload, timeout)
        if isinstance(reply, Mapping) and reply.get("model") and reply["model"] != self.model:
            raise ValueError("unexpected decision model from OQLLM")
        return reply

    def build_decision_context(
        self,
        ctx: AccessContext,
        goal: str,
        *,
        now_us: int | None = None,
        window_seconds: int = 7200,
        repository: str | None = None,
        op_prefix: str | None = None,
        max_candidates: int = 24,
    ) -> dict[str, Any]:
        """Build a bounded, ACL-safe decision packet from live logs, plans, resources, and registered URI/URL/URN entries."""
        ts = now_us if now_us is not None else int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        brief = self.store.heyasa_brief(ctx, now_us=ts, window_seconds=window_seconds, repository=repository)
        ops = self.registry.decision_candidates(
            ctx,
            self.catalog,
            allowed_effects=self.allowed_effects,
            include_mutating_proposals=self.include_mutating_proposals,
            prefix=op_prefix,
            limit=max(1, min(60, int(max_candidates))),
        )
        urls = self.registry.search(ctx, kind="url", only_available=True, limit=12)
        urns = self.registry.search(ctx, kind="urn", limit=16)

        criteria: dict[str, str] = {}
        uri_by_option: dict[str, dict[str, Any]] = {}
        for idx, op in enumerate(ops):
            opt_key = f"op_{idx}"
            eff = ",".join(op.get("effects") or ("pure",))
            desc = (op.get("description") or op["address"])[:180]
            op_meta = op.get("metadata") or {}
            if op_meta.get("candidate_class") == "mutating_proposal":
                owner = op_meta.get("admission_owner") or op["system"]
                criteria[opt_key] = f"{op['address']} [{op['system']} | PROPOSAL-ONLY | owner={owner} | effects={eff}]: {desc}"
            else:
                criteria[opt_key] = f"{op['address']} [{op['system']} | effects={eff}]: {desc}"
            uri_by_option[opt_key] = op
        for abstain_key, abstain_desc in ABSTENTION_OPTIONS.items():
            criteria[abstain_key] = abstain_desc

        admitted_uris = {op["address"] for op in ops}
        compact_state = {
            "goal": goal.strip()[:600],
            "principal": ctx.principal,
            "repository": repository,
            "recent_failures": brief["failure_count"],
            "top_failure_hotspots": brief["top_failure_hotspots"][:5],
            "failure_op_families": brief["failure_op_families"][:5],
            "planned_steps_count": brief["planned_steps_count"],
            "ready_to_execute_now": [
                step["uri"] for step in brief["ready_to_execute_now"] if step["uri"] in admitted_uris
            ][:5],
            "access_deny_hotspots": brief["access_deny_hotspots"][:3],
            "available_services": [u["address"] for u in urls[:8]],
            "available_resources": [u["address"] for u in urns[:10]],
        }
        return {
            "at_us": ts,
            "state": compact_state,
            "criteria": criteria,
            "uri_by_option": uri_by_option,
        }

    def _empty_decision_result(self, candidate_count: int) -> dict[str, Any]:
        return {
            "schema": "uritime.urtlog.decision/v1",
            "status": "blocked",
            "advisory_only": True,
            "execution_allowed": False,
            "executed": False,
            "model": self.model,
            "transport": self.transport,
            "endpoint": self.origin,
            "selected_option": None,
            "selected_uri": None,
            "selected_urn": None,
            "selected_catalog_revision": None,
            "selected_catalog_expires_at": None,
            "selected_effects": [],
            "selected_candidate_class": None,
            "selected_admission_owner": None,
            "requires_owner_admission": False,
            "confidence": 0.0,
            "probabilities": {},
            "candidates_considered": candidate_count,
        }

    @staticmethod
    def _extract_systemone_probabilities(reply: dict[str, Any]) -> Any:
        # Ollama System One returns either {"answers":..., "probabilities":...} or {"results":{"selected_operation":{"probabilities":...}}}
        if isinstance(reply.get("probabilities"), dict):
            if (raw_probs := reply["probabilities"].get("selected_operation")) is not None:
                return raw_probs
        for container_key, fallback_key in (("results", "scores"), ("questions", "distribution")):
            container = reply.get(container_key)
            if isinstance(container, dict) and isinstance(qres := container.get("selected_operation"), dict):
                if (raw_probs := qres.get("probabilities") or qres.get(fallback_key)) is not None:
                    return raw_probs
        return None

    def _score_decision_candidates(
        self, packet: dict[str, Any], expected_opts: set[str], timeout_seconds: float,
    ) -> dict[str, float]:
        criteria = packet["criteria"]
        if self.transport == "oqllm" or self.model == "d1:2b":
            payload = {
                "model": self.model,
                "offline": True,
                "timeout": timeout_seconds,
                "state": packet["state"],
                "questions": [
                    {
                        "id": "selected_operation",
                        "type": "choice",
                        "question": (
                            "Choose the single best registered URI operation for the goal based on live URTLog "
                            "failure hotspots, pending plans, and available resources. Abstain with NO_MATCH, "
                            "CLARIFY, or PLAN_REQUIRED when appropriate. Selection never grants execution authority."
                        ),
                        "options": criteria,
                    }
                ],
            }
            reply = self._request_decision(payload, timeout_seconds)
            raw_probs = (reply.get("probabilities") or {}).get("selected_operation")
            return _validate_probabilities(raw_probs, expected_opts)
        payload = {
            "model": self.model,
            "context": json.dumps(packet["state"], sort_keys=True, ensure_ascii=False),
            "questions": {
                "selected_operation": {
                    "type": "choice",
                    "instructions": (
                        "Select the best registered URI operation for the goal given the URTLog hotspots, "
                        "active plans, and resources. Choose NO_MATCH, CLARIFY, or PLAN_REQUIRED if no single "
                        "operation fits safely."
                    ),
                    "criteria": criteria,
                }
            },
        }
        reply = self._post_json(self.origin, "/v1/systemone", payload, timeout_seconds)
        return _validate_probabilities(self._extract_systemone_probabilities(reply), expected_opts)

    def _verify_selected_candidate(
        self, ctx: AccessContext, chosen_entry: dict[str, Any] | None, *,
        lock_ctx: Any, op_prefix: str | None, max_candidates: int,
    ) -> bool:
        if chosen_entry is None:
            return True
        with lock_ctx:
            available = self.registry.decision_candidates(
                ctx, self.catalog, allowed_effects=self.allowed_effects,
                include_mutating_proposals=self.include_mutating_proposals, prefix=op_prefix,
                limit=max(1, min(60, int(max_candidates))),
            )
        return chosen_entry in available

    @staticmethod
    def _selected_entry_fields(chosen_entry: dict[str, Any] | None) -> dict[str, Any]:
        if not chosen_entry:
            return {}
        chosen_meta = chosen_entry.get("metadata") or {}
        return {
            "selected_uri": chosen_entry["address"],
            "selected_urn": chosen_entry.get("linked_urn"),
            "selected_catalog_revision": chosen_entry["revision"],
            "selected_catalog_expires_at": chosen_entry["expires_at"],
            "selected_effects": chosen_entry["effects"],
            "selected_candidate_class": chosen_meta.get("candidate_class"),
            "selected_admission_owner": chosen_meta.get("admission_owner"),
            "requires_owner_admission": bool(chosen_meta.get("requires_owner_admission", False)),
        }

    def _record_decision_verdict(
        self, ctx: AccessContext, *, lock_ctx: Any, packet: dict[str, Any], goal: str,
        selected: str, top_score: float, elapsed_ms: float, repository: str | None,
        result: dict[str, Any],
    ) -> str:
        # Record immutable advisory LOG in UrtLogStore so Heyasa remembers why this option was ranked #1
        at_us = packet["at_us"]
        eid_basis = f"{at_us}|{ctx.principal}|{self.model}|{goal}|{selected}"
        eid = f"d1-{hashlib.sha256(eid_basis.encode('utf-8')).hexdigest()[:16]}"
        with lock_ctx:
            self.store.append(
                UrtEventRecord(
                    event_id=eid,
                    kind="log",
                    source="decision-d1",
                    urt=UrtTime(at_us=at_us, start_us=at_us, end_us=at_us + max(1, int(elapsed_ms * 1000))),
                    uri=OperationUri.parse(f"subllm://decision/{self.model.replace(':', '_')}/select"),
                    inputs=(DataRef(urn=f"urn:uritime:decision:goal:{hashlib.sha256(goal.encode('utf-8')).hexdigest()[:12]}", role="goal"),),
                    outputs=(
                        DataRef(
                            urn=f"urn:uritime:decision:verdict:{eid}",
                            role="advisory_verdict",
                        ),
                    ),
                    status="succeeded",
                    repository=repository,
                    actor=f"model:{self.model}",
                    sensitivity="internal",
                    owner_principal=ctx.principal,
                    stage="completed",
                    log_type="audit",
                    summary=f"D1 advisory={selected} (p={top_score:.3f}, {elapsed_ms}ms)",
                    metadata={
                        "advisory_only": True,
                        "selected_option": selected,
                        "confidence": top_score,
                        "elapsed_ms": elapsed_ms,
                        "catalog_revision": result["selected_catalog_revision"],
                        "catalog_expires_at": result["selected_catalog_expires_at"],
                        "effects": result["selected_effects"],
                        "candidate_class": result["selected_candidate_class"],
                        "admission_owner": result["selected_admission_owner"],
                    },
                    custody=Custody(commissioned_by=ctx.principal, executed_by=f"model:{self.model}", recipients=(ctx.principal,)),
                )
            )
        return eid

    def _finalize_decision_scores(
        self, ctx: AccessContext, *, base_result: dict[str, Any], packet: dict[str, Any],
        scores: dict[str, float], elapsed_ms: float, goal: str, repository: str | None,
        op_prefix: str | None, max_candidates: int, lock_ctx: Any,
    ) -> dict[str, Any]:
        top_score = max(scores.values())
        winners = [k for k, v in scores.items() if v == top_score]
        if len(winners) != 1:
            return {**base_result, "elapsed_ms": elapsed_ms, "probabilities": scores, "reason": "ambiguous_tie"}

        selected = winners[0]
        is_abstain = selected in ABSTENTION_OPTIONS
        chosen_entry = None if is_abstain else packet["uri_by_option"].get(selected)
        if not self._verify_selected_candidate(
            ctx, chosen_entry, lock_ctx=lock_ctx, op_prefix=op_prefix, max_candidates=max_candidates,
        ):
            return {
                **base_result, "elapsed_ms": elapsed_ms, "probabilities": scores,
                "reason": "registry_candidate_changed",
            }
        result = {
            **base_result,
            **self._selected_entry_fields(chosen_entry),
            "status": selected.lower() if is_abstain else "proposed",
            "reason": "model_abstained" if is_abstain else "advisory_proposal_requires_admission",
            "selected_option": selected,
            "confidence": round(top_score, 6),
            "probabilities": scores,
            "elapsed_ms": elapsed_ms,
        }
        result["decision_event_id"] = self._record_decision_verdict(
            ctx, lock_ctx=lock_ctx, packet=packet, goal=goal, selected=selected,
            top_score=top_score, elapsed_ms=elapsed_ms, repository=repository, result=result,
        )
        return result

    def decide_next_operation(
        self,
        ctx: AccessContext,
        goal: str,
        *,
        now_us: int | None = None,
        window_seconds: int = 7200,
        repository: str | None = None,
        op_prefix: str | None = None,
        max_candidates: int = 24,
        timeout_seconds: float = 35.0,
        store_lock: Any = None,
    ) -> dict[str, Any]:
        """Ask local Liquid AI D1 to rank registered operations and log the advisory verdict into `UrtLogStore`."""
        lock_ctx = store_lock if store_lock is not None else nullcontext()
        with lock_ctx:
            packet = self.build_decision_context(
                ctx,
                goal,
                now_us=now_us,
                window_seconds=window_seconds,
                repository=repository,
                op_prefix=op_prefix,
                max_candidates=max_candidates,
            )
        base_result = self._empty_decision_result(len(packet["uri_by_option"]))
        if not packet["uri_by_option"]:
            return {**base_result, "reason": "empty_registry_candidates"}

        t0 = time.monotonic()
        try:
            scores = self._score_decision_candidates(packet, set(packet["criteria"]), timeout_seconds)
        except (HTTPError, URLError, OSError, TimeoutError, ValueError, KeyError, TypeError) as exc:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {**base_result, "elapsed_ms": elapsed_ms, "reason": f"decision_unavailable:{type(exc).__name__}", "error": str(exc)}

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return self._finalize_decision_scores(
            ctx, base_result=base_result, packet=packet, scores=scores, elapsed_ms=elapsed_ms,
            goal=goal, repository=repository, op_prefix=op_prefix,
            max_candidates=max_candidates, lock_ctx=lock_ctx,
        )

    def decide_choice_questions(self, ctx: AccessContext, params: Mapping[str, Any]) -> dict[str, Any]:
        """Run advisory D1 selection over caller-supplied bounded `choice`, `score`, and `noul` questions."""
        raw_questions = params.get("questions")
        if not isinstance(raw_questions, (list, tuple)) or not 1 <= len(raw_questions) <= 8:
            raise ValueError("questions must be a non-empty list of 1..8 decision specifications")
        normalized_questions: list[dict[str, Any]] = []
        expected_by_qid: dict[str, set[str]] = {}
        for item in raw_questions:
            normalized_q, expected_opts = _normalize_decision_question(item, set(expected_by_qid))
            normalized_questions.append(normalized_q)
            expected_by_qid[normalized_q["id"]] = expected_opts

        timeout_raw = params.get("timeout") if params.get("timeout") is not None else params.get("timeout_seconds")
        timeout_seconds = max(0.5, min(60.0, float(15.0 if timeout_raw is None else timeout_raw)))
        state = params.get("state", "")
        repository = str(params.get("repository") or "").strip() or None
        at_us = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        t0 = time.monotonic()
        base: dict[str, Any] = {
            "schema": "uritime.urtlog.decision/v1",
            "status": "blocked",
            "advisory_only": True,
            "execution_allowed": False,
            "executed": False,
            "model": self.model,
            "transport": self.transport,
            "endpoint": self.origin,
            "answers": {},
            "probabilities": {},
            "selected_option": None,
            "confidence": 0.0,
        }
        req_payload = {
            "model": self.model,
            "offline": bool(params.get("offline", True)),
            "timeout": timeout_seconds,
            "state": state,
            "questions": normalized_questions,
        }
        try:
            reply = self._request_decision(req_payload, timeout_seconds)
            raw_probs_map = reply.get("probabilities")
            if not isinstance(raw_probs_map, Mapping):
                raise ValueError("decision response missing probabilities map")
            validated_probs: dict[str, dict[str, float]] = {
                qid: _validate_probabilities(raw_probs_map.get(qid), expected_opts)
                for qid, expected_opts in expected_by_qid.items()
            }
        except (HTTPError, URLError, OSError, TimeoutError, ValueError, KeyError, TypeError) as exc:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            return {
                **base,
                "elapsed_ms": elapsed_ms,
                "reason": f"decision_unavailable:{type(exc).__name__}",
                "error": str(exc),
            }

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        answers: dict[str, str] = {}
        for qid, scores in validated_probs.items():
            top_score = max(scores.values())
            winners = [k for k, v in scores.items() if v == top_score]
            if len(winners) != 1:
                return {
                    **base,
                    "probabilities": validated_probs,
                    "elapsed_ms": elapsed_ms,
                    "reason": "ambiguous_tie",
                }
            answers[qid] = winners[0]

        first_qid = normalized_questions[0]["id"]
        primary_selected = answers[first_qid]
        primary_score = validated_probs[first_qid][primary_selected]
        is_abstain = primary_selected in ABSTENTION_OPTIONS
        status = primary_selected.lower() if is_abstain else "proposed"
        state_text = json.dumps(state, sort_keys=True, ensure_ascii=False) if not isinstance(state, str) else state
        eid_basis = f"{at_us}|{ctx.principal}|{self.model}|{first_qid}|{primary_selected}|{hashlib.sha256(state_text.encode('utf-8')).hexdigest()[:12]}"
        eid = f"d1-{hashlib.sha256(eid_basis.encode('utf-8')).hexdigest()[:16]}"
        self.store.append(
            UrtEventRecord(
                event_id=eid,
                kind="log",
                source="decision-d1",
                urt=UrtTime(at_us=at_us, start_us=at_us, end_us=at_us + max(1, int(elapsed_ms * 1000))),
                uri=OperationUri.parse(f"subllm://decision/{self.model.replace(':', '_')}/select"),
                inputs=(
                    DataRef(
                        urn=f"urn:uritime:decision:choice:{hashlib.sha256(state_text.encode('utf-8')).hexdigest()[:12]}",
                        role="choice_state",
                    ),
                ),
                outputs=(DataRef(urn=f"urn:uritime:decision:verdict:{eid}", role="advisory_verdict"),),
                status="succeeded",
                repository=repository,
                actor=f"model:{self.model}",
                sensitivity="internal",
                owner_principal=ctx.principal,
                stage="completed",
                log_type="audit",
                summary=f"D1 choice advisory={primary_selected} (p={primary_score:.3f}, {elapsed_ms}ms)",
                metadata={
                    "advisory_only": True,
                    "mode": "choice_questions",
                    "selected_option": primary_selected,
                    "confidence": round(primary_score, 6),
                    "elapsed_ms": elapsed_ms,
                    "question_ids": list(answers),
                    "question_types": {q["id"]: q["type"] for q in normalized_questions},
                },
                custody=Custody(
                    commissioned_by=ctx.principal,
                    executed_by=f"model:{self.model}",
                    recipients=(ctx.principal,),
                ),
            )
        )
        return {
            **base,
            "status": status,
            "model": str(reply.get("model") or self.model),
            "answers": answers,
            "probabilities": validated_probs,
            "selected_option": primary_selected,
            "confidence": round(primary_score, 6),
            "elapsed_ms": elapsed_ms,
            "decision_event_id": eid,
        }
