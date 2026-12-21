"""Real-time two-line-per-event URTLog terminal table renderer and WAL stream follower.

Each event renders cleanly in two aligned rows:
- Line 1 (``A``): URTLog addresses (``URT``, ``URI``, ``URN_IN``, ``URN_OUT``, custody/actor/call address)
- Line 2 (``V``): URTLog values (``KIND/status/stage``, ``source/#seq/event_id``, URN roles/digests, summary/payload),
  strictly clamped to each column's width.
"""
from __future__ import annotations


import argparse
from dataclasses import dataclass
import json
import re
import shutil
import sys
import threading
import time
from typing import Any, TextIO

from .bridge_kernel import resolve_state_dir
from .dsl import parse_utc_us, prefix_upper_bound
from .security import AccessContext
from .store import UrtLogStore, _record_from_json, fts_query_expression

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

_FLEX_SPECS: tuple[tuple[str, int, int], ...] = (
    ("URT", 19, 14),
    ("URI", 22, 14),
    ("URN_IN", 18, 10),
    ("URN_OUT", 18, 10),
    ("ACTOR / VALUE", 23, 12),
)
_HEADERS: tuple[str, ...] = ("T", *(name for name, _, _ in _FLEX_SPECS))

_RESET = "\x1b[0m"
_DIM = "\x1b[2m"
_CYAN = "\x1b[36m"
_GREEN = "\x1b[32m"
_RED = "\x1b[31m"
_YELLOW = "\x1b[33m"
_BLUE = "\x1b[34m"
_BOLD = "\x1b[1m"


@dataclass(frozen=True)
class TableFilter:
    """Filter parameters for incremental and snapshot URTLog table queries."""

    kind: str | None = None
    source: str | None = None
    repository: str | None = None
    op_prefix: str | None = None
    res_prefix: str | None = None
    time_prefix: str | None = None
    call_prefix: str | None = None
    stage: str | None = None
    log_type: str | None = None
    status: str | None = None
    input_urn: str | None = None
    output_urn: str | None = None
    since_us: int | None = None
    until_us: int | None = None
    text_query: str | None = None


def sanitize_cell_text(text: Any) -> str:
    """Strip ANSI/control sequences and normalize whitespace for single-line table cells."""
    raw = "" if text is None else str(text)
    stripped = _ANSI_CSI_RE.sub("", raw)
    stripped = _ANSI_ESC_RE.sub("", stripped)
    stripped = _CTRL_RE.sub(" ", stripped)
    return " ".join(stripped.split())


def clamp_cell(text: Any, width: int, *, ascii_mode: bool = False) -> str:
    """Truncate or right-pad text to exact ``width`` characters without overflowing."""
    if width <= 0:
        return ""
    clean = sanitize_cell_text(text)
    if len(clean) <= width:
        return clean.ljust(width)
    ellipsis = "..." if ascii_mode else "…"
    if width <= len(ellipsis):
        return clean[:width]
    return clean[: width - len(ellipsis)] + ellipsis


def resolve_terminal_width(explicit_width: int | None = None, *, default: int = 120) -> int:
    """Resolve effective display width, honoring explicit override and minimum safe width."""
    if explicit_width is not None:
        return max(40, int(explicit_width))
    cols = shutil.get_terminal_size((default, 24)).columns
    return max(40, int(cols))


def compute_column_widths(total_width: int) -> tuple[int, int, int, int, int, int]:
    """Compute `(T, URT, URI, URN_IN, URN_OUT, ACTOR/VALUE)` widths fitting ``total_width``."""
    width = max(40, int(total_width))
    sep_total = 3 * (len(_HEADERS) - 1)  # 5 separators of 3 chars = 15
    t_col = 1
    available = width - sep_total - t_col

    weights = [w for _, w, _ in _FLEX_SPECS]
    mins = [m for _, _, m in _FLEX_SPECS]
    total_weight = sum(weights)

    if available >= sum(mins):
        extra = available - sum(mins)
        widths = list(mins)
        exact = [extra * w / total_weight for w in weights]
        floors = [int(v) for v in exact]
        for idx, add in enumerate(floors):
            widths[idx] += add
        rem = extra - sum(floors)
        order = sorted(range(len(weights)), key=lambda i: (-(exact[i] - floors[i]), -weights[i], i))
        for i in range(rem):
            widths[order[i % len(order)]] += 1
    else:
        floor_min = 3
        widths = [floor_min] * len(weights)
        rem_avail = max(0, available - floor_min * len(weights))
        exact = [rem_avail * w / total_weight for w in weights]
        floors = [int(v) for v in exact]
        for idx, add in enumerate(floors):
            widths[idx] += add
        rem = available - sum(widths)
        order = sorted(range(len(weights)), key=lambda i: (-weights[i], i))
        idx = 0
        while rem > 0:
            widths[order[idx % len(order)]] += 1
            rem -= 1
            idx += 1

    return (t_col, widths[0], widths[1], widths[2], widths[3], widths[4])


def _short_digest(digest: str | None) -> str:
    if not digest:
        return ""
    raw = sanitize_cell_text(digest)
    if raw.startswith("ni:///"):
        algo, _, val = raw[6:].partition(";")
        short_algo = algo.replace("sha-256", "sha256")
        return f"{short_algo}:{val[:10]}"
    return raw[:14]


def _format_urn_address(refs: Any) -> str:
    if not isinstance(refs, list) or not refs:
        return "-"
    first = refs[0] if isinstance(refs[0], dict) else {}
    urn = sanitize_cell_text(first.get("urn") or "-")
    if len(refs) > 1:
        return f"{urn} (+{len(refs) - 1})"
    return urn


def _format_urn_value(refs: Any) -> str:
    if not isinstance(refs, list) or not refs:
        return "-"
    first = refs[0] if isinstance(refs[0], dict) else {}
    if first.get("redacted"):
        return "[redacted]"
    parts: list[str] = []
    role = sanitize_cell_text(first.get("role") or "")
    if role:
        parts.append(role)
    dig = _short_digest(first.get("digest"))
    if dig:
        parts.append(dig)
    if first.get("planned"):
        parts.append("planned")
    size_bytes = first.get("size_bytes")
    if isinstance(size_bytes, int) and not isinstance(size_bytes, bool):
        parts.append(f"{size_bytes}B")
    if len(refs) > 1:
        parts.append(f"items={len(refs)}")
    return " ".join(parts) if parts else "-"


def _format_metadata_values(metadata: Any) -> str:
    if not isinstance(metadata, dict) or not metadata:
        return ""
    pairs: list[str] = []
    for key in sorted(metadata.keys()):
        val = metadata[key]
        if isinstance(val, (str, int, float, bool)) or val is None:
            pairs.append(f"{key}={sanitize_cell_text(val)}")
        else:
            pairs.append(f"{key}={sanitize_cell_text(json.dumps(val, ensure_ascii=False, separators=(',', ':')))}")
        if len(pairs) >= 4:
            break
    return " ".join(pairs)


_KIND_LABELS: dict[str, str] = {
    "log": "LOG",
    "intent": "PLAN",
    "template": "TEMPLATE",
    "trigger": "TRIGGER",
    "sensor": "SENSOR",
    "contract": "CONTRACT",
}


def _dict_field(event: dict[str, Any], key: str) -> dict[str, Any]:
    """Return nested dictionary field or empty dict when absent/non-mapping."""
    val = event.get(key)
    return val if isinstance(val, dict) else {}


def _extract_row_header(event: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Extract normalized `(kind_label, status, stage, event_id, source)` cells."""
    kind_raw = str(event.get("kind") or "log").lower()
    kind_label = _KIND_LABELS.get(kind_raw, kind_raw.upper())
    status = sanitize_cell_text(event.get("status") or "unknown")
    stage = sanitize_cell_text(event.get("stage") or "completed")
    event_id = sanitize_cell_text(event.get("event_id") or "")
    source = sanitize_cell_text(event.get("source") or "")
    return kind_label, status, stage, event_id, source


def _format_urt_address(urt: dict[str, Any], *, urt_width: int) -> str:
    """Format URT address line preferring full URT URI at wide widths."""
    if urt_width >= 36 and urt.get("urt_uri"):
        return sanitize_cell_text(urt.get("urt_uri"))
    tpath = sanitize_cell_text(urt.get("time_path") or "")
    # `t/YYYY/MM/DD/HH/MM/SS` (21 chars) fits narrow columns while preserving full date/second.
    return tpath[:21] if tpath else sanitize_cell_text(urt.get("at") or "-")


def _format_urt_value(urt: dict[str, Any], *, kind_label: str, status: str, stage: str) -> str:
    """Format URT value line including kind, status, stage, and optional step/interval."""
    parts = [kind_label, status, stage]
    step_s = int(urt.get("step_seconds") or 0)
    if step_s > 0:
        parts.append(f"PT{step_s}S")
    elif urt.get("kind") == "interval" and urt.get("start") and urt.get("end"):
        parts.append(f"{urt['start']}..{urt['end']}")
    return " ".join(parts)


def _format_uri_columns(uri: dict[str, Any], *, source: str, seq: int | None, event_id: str) -> tuple[str, str]:
    """Format `(uri_address, uri_value)` columns from operation URI dict and event metadata."""
    uri_addr = sanitize_cell_text(uri.get("raw") or "-")
    parts = [p for p in (source, f"#{seq}" if seq is not None else "", event_id) if p]
    params = uri.get("params")
    if isinstance(params, dict) and params:
        param_str = " ".join(f"{k}={sanitize_cell_text(v)}" for k, v in sorted(params.items())[:2])
        parts.append(param_str)
    return uri_addr, " ".join(parts) if parts else "-"


def _format_actor_address(event: dict[str, Any]) -> str:
    """Format actor/custody address line with call_path fallback for system actors and repository tag."""
    custody = _dict_field(event, "custody")
    executed_by = sanitize_cell_text(custody.get("executed_by") or event.get("actor") or "system")
    call_path = sanitize_cell_text(event.get("call_path") or "")
    repository = sanitize_cell_text(event.get("repository") or "")
    actor_addr = call_path if (executed_by == "system" and call_path) else executed_by
    return f"{actor_addr} @{repository}" if repository else actor_addr


def _format_row_summary(event: dict[str, Any]) -> str:
    """Resolve row summary text from `summary`, serialized `metadata`, or `dsl` fallback."""
    summary = sanitize_cell_text(event.get("summary") or "")
    if summary:
        return summary
    summary = _format_metadata_values(event.get("metadata"))
    if summary:
        return summary
    return sanitize_cell_text(event.get("dsl") or "-")


def extract_table_row(
    event: dict[str, Any],
    *,
    seq: int | None = None,
    urt_width: int = 22,
) -> dict[str, Any]:
    """Extract normalized 2-line (addresses vs. values) fields in URTLog standard."""
    kind_label, status, stage, event_id, source = _extract_row_header(event)
    urt = _dict_field(event, "urt")
    uri_addr, uri_val = _format_uri_columns(_dict_field(event, "uri"), source=source, seq=seq, event_id=event_id)
    inputs = event.get("inputs")
    outputs = event.get("outputs")
    return {
        "seq": seq,
        "event_id": event_id,
        "kind": kind_label,
        "status": status,
        "stage": stage,
        "addresses": {
            "urt": _format_urt_address(urt, urt_width=urt_width),
            "uri": uri_addr,
            "urn_in": _format_urn_address(inputs),
            "urn_out": _format_urn_address(outputs),
            "actor": _format_actor_address(event),
        },
        "values": {
            "urt": _format_urt_value(urt, kind_label=kind_label, status=status, stage=stage),
            "uri": uri_val,
            "urn_in": _format_urn_value(inputs),
            "urn_out": _format_urn_value(outputs),
            "value": _format_row_summary(event),
        },
    }


def _status_color(status: str) -> str:
    low = status.lower()
    if low == "succeeded":
        return _GREEN
    if low == "failed":
        return _RED
    if low in {"planned", "started", "in_flight"}:
        return _YELLOW
    return _BLUE


def _join_cells(cells: tuple[str, ...], *, ascii_mode: bool = False) -> str:
    sep = " | " if ascii_mode else " │ "
    return sep.join(cells)


def _rule_line(widths: tuple[int, int, int, int, int, int], *, ascii_mode: bool = False) -> str:
    fill = "-" if ascii_mode else "─"
    cross = "-+-" if ascii_mode else "─┼─"
    return cross.join(fill * w for w in widths)


def render_table_header(
    widths: tuple[int, int, int, int, int, int],
    *,
    ascii_mode: bool = False,
    use_color: bool = False,
) -> list[str]:
    """Render column headers and top divider rule within exact ``widths``."""
    cells = tuple(clamp_cell(title, w, ascii_mode=ascii_mode) for title, w in zip(_HEADERS, widths))
    line = _join_cells(cells, ascii_mode=ascii_mode)
    rule = _rule_line(widths, ascii_mode=ascii_mode)
    if use_color:
        line = f"{_BOLD}{line}{_RESET}"
        rule = f"{_DIM}{rule}{_RESET}"
    return [line, rule]


def render_table_row(
    event: dict[str, Any],
    widths: tuple[int, int, int, int, int, int],
    *,
    seq: int | None = None,
    ascii_mode: bool = False,
    use_color: bool = False,
    include_separator: bool = True,
) -> list[str]:
    """Render one URTLog event as two width-clamped lines: addresses (A) then values (V)."""
    row = extract_table_row(event, seq=seq, urt_width=widths[1])
    addr = row["addresses"]
    vals = row["values"]

    addr_cells = (
        clamp_cell("A", widths[0], ascii_mode=ascii_mode),
        clamp_cell(addr["urt"], widths[1], ascii_mode=ascii_mode),
        clamp_cell(addr["uri"], widths[2], ascii_mode=ascii_mode),
        clamp_cell(addr["urn_in"], widths[3], ascii_mode=ascii_mode),
        clamp_cell(addr["urn_out"], widths[4], ascii_mode=ascii_mode),
        clamp_cell(addr["actor"], widths[5], ascii_mode=ascii_mode),
    )
    val_cells = (
        clamp_cell("V", widths[0], ascii_mode=ascii_mode),
        clamp_cell(vals["urt"], widths[1], ascii_mode=ascii_mode),
        clamp_cell(vals["uri"], widths[2], ascii_mode=ascii_mode),
        clamp_cell(vals["urn_in"], widths[3], ascii_mode=ascii_mode),
        clamp_cell(vals["urn_out"], widths[4], ascii_mode=ascii_mode),
        clamp_cell(vals["value"], widths[5], ascii_mode=ascii_mode),
    )

    if use_color:
        addr_colored = (
            f"{_CYAN}{addr_cells[0]}{_RESET}",
            f"{_CYAN}{addr_cells[1]}{_RESET}",
            f"{_CYAN}{addr_cells[2]}{_RESET}",
            f"{_DIM}{addr_cells[3]}{_RESET}",
            f"{_DIM}{addr_cells[4]}{_RESET}",
            f"{_DIM}{addr_cells[5]}{_RESET}",
        )
        scolor = _status_color(row["status"])
        val_colored = (
            f"{scolor}{val_cells[0]}{_RESET}",
            f"{scolor}{val_cells[1]}{_RESET}",
            val_cells[2],
            val_cells[3],
            val_cells[4],
            val_cells[5],
        )
        lines = [
            _join_cells(addr_colored, ascii_mode=ascii_mode),
            _join_cells(val_colored, ascii_mode=ascii_mode),
        ]
        if include_separator:
            lines.append(f"{_DIM}{_rule_line(widths, ascii_mode=ascii_mode)}{_RESET}")
        return lines

    lines = [
        _join_cells(addr_cells, ascii_mode=ascii_mode),
        _join_cells(val_cells, ascii_mode=ascii_mode),
    ]
    if include_separator:
        lines.append(_rule_line(widths, ascii_mode=ascii_mode))
    return lines


def render_event_table(
    events_with_seq: list[tuple[int | None, dict[str, Any]]],
    *,
    width: int | None = None,
    ascii_mode: bool = False,
    use_color: bool = False,
) -> str:
    """Render a complete static 2-line-per-event table snapshot bounded to ``width``."""
    resolved_width = resolve_terminal_width(width)
    widths = compute_column_widths(resolved_width)
    lines = render_table_header(widths, ascii_mode=ascii_mode, use_color=use_color)
    if not events_with_seq:
        lines.append(clamp_cell("(no matching events)", resolved_width, ascii_mode=ascii_mode))
        return "\n".join(lines)
    for seq, event in events_with_seq:
        lines.extend(
            render_table_row(
                event,
                widths,
                seq=seq,
                ascii_mode=ascii_mode,
                use_color=use_color,
                include_separator=True,
            )
        )
    return "\n".join(lines)


def _build_query_parts(filters: TableFilter, conn: Any) -> tuple[list[str], list[str], list[Any]]:
    clauses: list[str] = []
    joins: list[str] = []
    params: list[Any] = []

    if filters.kind:
        clauses.append("e.kind = ?")
        params.append(filters.kind)
    if filters.source:
        clauses.append("e.source = ?")
        params.append(filters.source)
    if filters.repository:
        clauses.append("e.repository = ?")
        params.append(filters.repository)
    if filters.op_prefix:
        clauses.append("e.op_path >= ? AND e.op_path < ?")
        params.extend([filters.op_prefix, prefix_upper_bound(filters.op_prefix)])
    if filters.time_prefix:
        clauses.append("e.time_path >= ? AND e.time_path < ?")
        params.extend([filters.time_prefix, prefix_upper_bound(filters.time_prefix)])
    if filters.call_prefix:
        clauses.append("e.call_path >= ? AND e.call_path < ?")
        params.extend([filters.call_prefix, prefix_upper_bound(filters.call_prefix)])
    if filters.stage:
        clauses.append("e.stage = ?")
        params.append(filters.stage)
    if filters.log_type:
        clauses.append("e.log_type = ?")
        params.append(filters.log_type)
    if filters.status:
        clauses.append("e.status = ?")
        params.append(filters.status)
    if filters.since_us is not None:
        clauses.append("e.range_end_us >= ?")
        params.append(int(filters.since_us))
    if filters.until_us is not None:
        clauses.append("e.range_start_us <= ?")
        params.append(int(filters.until_us))
    if filters.res_prefix:
        joins.append("JOIN event_urns u_res ON u_res.event_id = e.event_id")
        clauses.append("u_res.res_path >= ? AND u_res.res_path < ?")
        params.extend([filters.res_prefix, prefix_upper_bound(filters.res_prefix)])
    if filters.input_urn:
        joins.append("JOIN event_urns u_in ON u_in.event_id = e.event_id AND u_in.direction = 'in'")
        clauses.append("u_in.urn = ?")
        params.append(filters.input_urn)
    if filters.output_urn:
        joins.append("JOIN event_urns u_out ON u_out.event_id = e.event_id AND u_out.direction = 'out'")
        clauses.append("u_out.urn = ?")
        params.append(filters.output_urn)
    if filters.text_query:
        joins.append("JOIN events_fts f ON f.event_id = e.event_id")
        clauses.append("events_fts MATCH ?")
        params.append(fts_query_expression(conn, filters.text_query))
    return joins, clauses, params


def _redaction_passes(projected: dict[str, Any], filters: TableFilter) -> bool:
    redacted = projected.get("redacted_fields") or ()
    if filters.text_query and "uri" in redacted:
        return False
    if filters.op_prefix and "uri" in redacted:
        return False
    if filters.input_urn and not any(r.get("urn") == filters.input_urn for r in projected.get("inputs") or ()):
        return False
    if filters.output_urn and not any(r.get("urn") == filters.output_urn for r in projected.get("outputs") or ()):
        return False
    if filters.res_prefix and not any(
        (r.get("res_path") or "").startswith(filters.res_prefix)
        for r in (*(projected.get("inputs") or ()), *(projected.get("outputs") or ()))
    ):
        return False
    return True


def fetch_table_events(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    filters: TableFilter | None = None,
    after_seq: int | None = None,
    limit: int = 20,
) -> tuple[list[tuple[int, dict[str, Any]]], int]:
    """Fetch chronological `(seq, projected_event)` items under caller ACLs and return updated cursor."""
    flt = filters or TableFilter()
    clamped_limit = max(1, min(500, int(limit)))
    high_water_row = store.conn.execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM events").fetchone()
    high_water = int(high_water_row["max_seq"]) if high_water_row is not None else 0

    joins, clauses, params = _build_query_parts(flt, store.conn)

    if after_seq is None:
        if high_water <= 0:
            return [], 0
        sql = "SELECT DISTINCT e.seq, e.record_json FROM events e " + " ".join(joins)
        all_clauses = [*clauses, "e.seq <= ?"]
        all_params = [*params, high_water]
        sql += " WHERE " + " AND ".join(all_clauses)
        fetch_limit = min(2000, max(clamped_limit * 4, clamped_limit))
        sql += " ORDER BY e.seq DESC LIMIT ?"
        all_params.append(fetch_limit)
        raw_rows = store.conn.execute(sql, all_params).fetchall()
        matched: list[tuple[int, dict[str, Any]]] = []
        for row in raw_rows:
            rec = _record_from_json(row["record_json"])
            projected = store.policy.project_record(rec, ctx)
            if projected is None or not _redaction_passes(projected, flt):
                continue
            matched.append((int(row["seq"]), projected))
            if len(matched) >= clamped_limit:
                break
        matched.reverse()
        return matched, high_water

    cursor = int(after_seq)
    if high_water <= cursor:
        return [], cursor

    sql = "SELECT DISTINCT e.seq, e.record_json FROM events e " + " ".join(joins)
    all_clauses = [*clauses, "e.seq > ?", "e.seq <= ?"]
    all_params = [*params, cursor, high_water]
    sql += " WHERE " + " AND ".join(all_clauses)
    fetch_limit = min(2000, max(clamped_limit * 4, clamped_limit))
    sql += " ORDER BY e.seq ASC LIMIT ?"
    all_params.append(fetch_limit)

    raw_rows = store.conn.execute(sql, all_params).fetchall()
    matched = []
    last_scanned = cursor
    for row in raw_rows:
        last_scanned = int(row["seq"])
        rec = _record_from_json(row["record_json"])
        projected = store.policy.project_record(rec, ctx)
        if projected is None or not _redaction_passes(projected, flt):
            continue
        matched.append((last_scanned, projected))

    if len(raw_rows) >= fetch_limit:
        next_cursor = last_scanned
    else:
        next_cursor = max(cursor, high_water)
    return matched, next_cursor


def stream_event_table(
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    filters: TableFilter | None = None,
    after_seq: int | None = None,
    limit: int = 20,
    follow: bool = True,
    interval: float = 0.5,
    width: int | None = None,
    ascii_mode: bool = False,
    use_color: bool | None = None,
    json_output: bool = False,
    out: TextIO | None = None,
    stop_event: threading.Event | None = None,
    max_polls: int | None = None,
) -> int:
    """Render an initial table snapshot and optionally tail live URTLog events in real time."""
    stream = out if out is not None else sys.stdout
    color_enabled = bool(getattr(stream, "isatty", lambda: False)()) if use_color is None else bool(use_color)
    resolved_width = resolve_terminal_width(width)
    widths = compute_column_widths(resolved_width)

    def write_lines(lines: list[str]) -> None:
        for line in lines:
            stream.write(line + "\n")
        stream.flush()

    def emit_rows(items: list[tuple[int, dict[str, Any]]]) -> None:
        if json_output:
            for seq, evt in items:
                payload = {
                    "seq": seq,
                    **extract_table_row(evt, seq=seq, urt_width=widths[1]),
                }
                stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
            stream.flush()
            return
        buf: list[str] = []
        for seq, evt in items:
            buf.extend(
                render_table_row(
                    evt,
                    widths,
                    seq=seq,
                    ascii_mode=ascii_mode,
                    use_color=color_enabled,
                    include_separator=True,
                )
            )
        if buf:
            write_lines(buf)

    if not json_output:
        write_lines(render_table_header(widths, ascii_mode=ascii_mode, use_color=color_enabled))

    initial_items, cursor_seq = fetch_table_events(
        store,
        ctx,
        filters=filters,
        after_seq=after_seq,
        limit=limit,
    )
    if initial_items:
        emit_rows(initial_items)
    elif not follow and not json_output:
        write_lines([clamp_cell("(no matching events)", resolved_width, ascii_mode=ascii_mode)])

    if not follow:
        return 0

    poll_interval = max(0.05, float(interval))
    polls = 0
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if max_polls is not None and polls >= max_polls:
                break
            if stop_event is not None:
                if stop_event.wait(poll_interval):
                    break
            else:
                time.sleep(poll_interval)
            polls += 1

            if width is None and getattr(stream, "isatty", lambda: False)():
                new_width = resolve_terminal_width(None)
                if new_width != resolved_width:
                    resolved_width = new_width
                    widths = compute_column_widths(resolved_width)
                    if not json_output:
                        write_lines(render_table_header(widths, ascii_mode=ascii_mode, use_color=color_enabled))

            batch, cursor_seq = fetch_table_events(
                store,
                ctx,
                filters=filters,
                after_seq=cursor_seq,
                limit=limit,
            )
            if batch:
                emit_rows(batch)
    except KeyboardInterrupt:
        return 0
    return 0


def configure_table_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Attach URTLog table display and filter arguments to an argparse parser."""
    parser.add_argument("--once", "--no-follow", dest="follow", action="store_false", default=True,
                        help="Print matching events once and exit instead of streaming live")
    parser.add_argument("--follow", dest="follow", action="store_true",
                        help="Stream newly arriving events continuously (default)")
    parser.add_argument("--limit", type=int, default=20, help="Initial tail rows / per-poll batch limit")
    parser.add_argument("--after-seq", type=int, default=None, help="Stream strictly after this SQLite seq")
    parser.add_argument("--interval", type=float, default=0.5, help="Poll interval in seconds while streaming")
    parser.add_argument("--width", type=int, default=None, help="Fixed table width in columns (default: terminal width)")
    parser.add_argument("--ascii", action="store_true", help="Use ASCII borders and ellipsis")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Emit structured two-line rows as JSONL")

    parser.add_argument("--kind", choices=("log", "intent", "template", "trigger", "sensor", "contract"))
    parser.add_argument("--source")
    parser.add_argument("--repo")
    parser.add_argument("--op-prefix")
    parser.add_argument("--res-prefix")
    parser.add_argument("--time-prefix")
    parser.add_argument("--call-prefix")
    parser.add_argument("--stage")
    parser.add_argument("--log-type")
    parser.add_argument("--status")
    parser.add_argument("--input-urn")
    parser.add_argument("--output-urn")
    parser.add_argument("--since")
    parser.add_argument("--until")
    parser.add_argument("--text")
    return parser


def filter_from_args(args: argparse.Namespace) -> TableFilter:
    """Build a ``TableFilter`` from parsed CLI/shell arguments."""
    return TableFilter(
        kind=getattr(args, "kind", None),
        source=getattr(args, "source", None),
        repository=getattr(args, "repo", None),
        op_prefix=getattr(args, "op_prefix", None),
        res_prefix=getattr(args, "res_prefix", None),
        time_prefix=getattr(args, "time_prefix", None),
        call_prefix=getattr(args, "call_prefix", None),
        stage=getattr(args, "stage", None),
        log_type=getattr(args, "log_type", None),
        status=getattr(args, "status", None),
        input_urn=getattr(args, "input_urn", None),
        output_urn=getattr(args, "output_urn", None),
        since_us=parse_utc_us(args.since) if getattr(args, "since", None) else None,
        until_us=parse_utc_us(args.until) if getattr(args, "until", None) else None,
        text_query=getattr(args, "text", None),
    )


def run_table_command(
    args: argparse.Namespace,
    store: UrtLogStore,
    ctx: AccessContext,
    *,
    out: TextIO | None = None,
) -> int:
    """Execute the `table` command against an open ``UrtLogStore``."""
    return stream_event_table(
        store,
        ctx,
        filters=filter_from_args(args),
        after_seq=args.after_seq,
        limit=args.limit,
        follow=bool(args.follow),
        interval=args.interval,
        width=args.width,
        ascii_mode=bool(args.ascii),
        use_color=False if args.no_color else None,
        json_output=bool(args.json_output),
        out=out,
    )


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m urtlog.table_view`)."""
    from pathlib import Path

    parser = argparse.ArgumentParser(prog="urtlog-table", description="Real-time URTLog event table")
    parser.add_argument("--state", type=Path, default=resolve_state_dir() or Path(".urtlog"),
                        help="Journal directory (defaults to URTLOG_STATE_DIR, then .urtlog)")
    parser.add_argument("--principal", default="heyasa")
    parser.add_argument("--role", action="append", default=[])
    parser.add_argument("--group", action="append", default=[])
    parser.add_argument("--clearance", default="internal", choices=("public", "internal", "restricted", "secret"))
    configure_table_parser(parser)
    args = parser.parse_args(argv)
    ctx = AccessContext(
        principal=args.principal,
        roles=frozenset(r.strip() for r in (args.role or []) if r.strip()),
        groups=frozenset(g.strip() for g in (args.group or []) if g.strip()),
        max_sensitivity=args.clearance,
    )
    with UrtLogStore(args.state) as store:
        return run_table_command(args, store, ctx)


if __name__ == "__main__":
    raise SystemExit(main())
