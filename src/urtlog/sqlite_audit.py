"""Audit how UrtLog opens and shares SQLite connections.

RC5.49 lost 17 of 192 gateway runs because durable evidence reads went through a
shared connection while an independent writer thread committed. RC5.50 fixed
``get_record()`` in an external patch; this audit measures the whole surface so
the fix can be verified against the repository instead of trusted from a report.

The audit is static: it parses sources with :mod:`ast` and never opens a
database. A site is either an *independent* connection (``sqlite3.connect``) or a
*shared* one (``.execute`` on a connection held as an object attribute), and each
statement is classified as read, write or unknown.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Any, Iterable

SCHEMA = "urtlog.sqlite-connection-audit/v1"

SHARED_CONNECTION_ATTRS = frozenset({"conn", "connection", "_conn", "_connection", "db", "_db"})
READ_KEYWORDS = frozenset({"select", "explain"})
PRAGMA_KEYWORD = "pragma"
WRITE_KEYWORDS = frozenset(
    {
        "insert",
        "update",
        "delete",
        "replace",
        "create",
        "drop",
        "alter",
        "begin",
        "commit",
        "rollback",
        "vacuum",
        "attach",
        "reindex",
    }
)


class SqliteAuditError(ValueError):
    """Fail-closed input error; ``code`` is stable for callers and tests."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def statement_kind(sql: str | None) -> str:
    """Classify a SQL literal by its leading keyword."""

    if not sql:
        return "unknown"
    head = sql.strip().lstrip("(").split(None, 1)
    if not head:
        return "unknown"
    keyword = head[0].lower()
    if keyword == PRAGMA_KEYWORD:
        return "pragma"
    if keyword == "with":
        return "read"
    if keyword in READ_KEYWORDS:
        return "read"
    if keyword in WRITE_KEYWORDS:
        return "write"
    return "unknown"


def _call_name(node: ast.Call) -> tuple[str, str] | None:
    """Return ``(owner, attr)`` for attribute calls, e.g. ``self.conn.execute``."""

    func = node.func
    if not isinstance(func, ast.Attribute):
        return None
    value = func.value
    if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name):
        return f"{value.value.id}.{value.attr}", func.attr
    if isinstance(value, ast.Name):
        return value.id, func.attr
    return None


def _first_sql(node: ast.Call) -> str | None:
    if not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def _sql_head(sql: str | None) -> str | None:
    """Return the first SQL line, or ``None`` for empty or whitespace-only text."""

    if not sql:
        return None
    lines = sql.strip().splitlines()
    return lines[0][:120] if lines else None


def _is_sqlite_connect(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "connect":
        owner = func.value
        return isinstance(owner, ast.Name) and owner.id == "sqlite3"
    return False


def audit_source(path: Path, root: Path) -> list[dict[str, Any]]:
    """Return every connection site in one source file."""

    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError) as error:
        raise SqliteAuditError("audit_source_unreadable", f"{path}:{type(error).__name__}") from error
    relative = path.relative_to(root).as_posix()
    local_connections: dict[str, str] = {}
    sites: list[dict[str, Any]] = []

    # Pre-pass: collect locally opened connections regardless of traversal order.
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if _is_sqlite_connect(node.value):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        local_connections[target.id] = "independent"

    # Iterative traversal: real modules nest deeper than the recursion limit.
    pending: list[tuple[ast.AST, str]] = [(child, "<module>") for child in tree.body]
    while pending:
        node, function = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pending.extend((child, node.name) for child in ast.iter_child_nodes(node))
            continue
        if isinstance(node, ast.Call):
            if _is_sqlite_connect(node):
                sites.append(
                    {
                        "file": relative,
                        "line": node.lineno,
                        "function": function,
                        "category": "independent",
                        "connection": "sqlite3.connect",
                        "statement": "connect",
                        "sql": None,
                    }
                )
            else:
                named = _call_name(node)
                if named is not None:
                    owner, attr = named
                    shared_attr = owner.split(".", 1)[1] if owner.startswith("self.") else None
                    sql = _first_sql(node)
                    if attr in {"execute", "executemany", "executescript"} and shared_attr in SHARED_CONNECTION_ATTRS:
                        sites.append(
                            {
                                "file": relative,
                                "line": node.lineno,
                                "function": function,
                                "category": "shared",
                                "connection": owner,
                                "statement": statement_kind(sql),
                                "sql": _sql_head(sql),
                            }
                        )
                    elif attr in {"execute", "executemany"} and local_connections.get(owner) == "independent":
                        sites.append(
                            {
                                "file": relative,
                                "line": node.lineno,
                                "function": function,
                                "category": "independent",
                                "connection": owner,
                                "statement": statement_kind(sql),
                                "sql": _sql_head(sql),
                            }
                        )
        pending.extend((child, function) for child in ast.iter_child_nodes(node))
    return sorted(sites, key=lambda site: (site["file"], site["line"]))


def audit_tree(root: Path, patterns: Iterable[str] = ("*.py",)) -> dict[str, Any]:
    """Return the deterministic audit document for a source tree."""

    if not root.is_dir():
        raise SqliteAuditError("audit_root_missing", str(root))
    sites: list[dict[str, Any]] = []
    files = sorted({path for pattern in patterns for path in root.rglob(pattern) if path.is_file()})
    for path in files:
        sites.extend(audit_source(path, root))
    shared_reads = [site for site in sites if site["category"] == "shared" and site["statement"] == "read"]
    return {
        "schema": SCHEMA,
        "root": root.as_posix(),
        "files": len(files),
        "sites": sites,
        "summary": {
            "sites": len(sites),
            "independent": sum(1 for site in sites if site["category"] == "independent"),
            "shared": sum(1 for site in sites if site["category"] == "shared"),
            "sharedReads": len(shared_reads),
            "sharedWrites": sum(
                1 for site in sites if site["category"] == "shared" and site["statement"] == "write"
            ),
            "sharedPragmas": sum(
                1 for site in sites if site["category"] == "shared" and site["statement"] == "pragma"
            ),
            "unknownStatements": sum(1 for site in sites if site["statement"] == "unknown"),
        },
        "sharedReads": shared_reads,
    }



def render_text(document: dict[str, Any]) -> str:
    summary = document["summary"]
    lines = [
        f"schema: {document['schema']}",
        f"root: {document['root']} files: {document['files']}",
        f"sites: {summary['sites']} independent: {summary['independent']} "
        f"shared: {summary['shared']} sharedReads: {summary['sharedReads']}",
    ]
    for site in document["sharedReads"]:
        lines.append(f"  shared read: {site['file']}:{site['line']} {site['connection']} — {site['sql']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="src/urtlog", help="Source tree to audit")
    parser.add_argument("-o", "--output", type=Path, help="Write the audit document here")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    parser.add_argument(
        "--fail-on-shared-reads",
        action="store_true",
        help="Exit 1 when a read statement uses a shared connection",
    )
    args = parser.parse_args(argv)

    try:
        document = audit_tree(Path(args.root))
    except SqliteAuditError as error:
        print(json.dumps({"schema": SCHEMA, "error": str(error)}), file=sys.stderr)
        return 2

    rendered = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.format == "json"
        else render_text(document) + "\n"
    )
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    if args.fail_on_shared_reads and document["summary"]["sharedReads"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

