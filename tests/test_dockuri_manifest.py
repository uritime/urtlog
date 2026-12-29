# SPDX-License-Identifier: Apache-2.0
"""Conformance and live closed-schema tests for operations/dockuri.json."""

from __future__ import annotations

import importlib
import inspect
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator as _Draft202012Validator
except ImportError:
    _Draft202012Validator = None

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
MANIFEST_PATH = ROOT / "operations" / "dockuri.json"
SCALAR_TYPES = frozenset({"string", "integer", "number", "boolean", "null"})
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh" + r"p_|"
    + "github_" + r"pat_|"
    + "sk" + r"-[A-Za-z0-9_-]{12,}|"
    + "AK" + r"IA[0-9A-Z]{16}|"
    + "PRIV" + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def _assert_closed_output_schema(schema: Any, path: str = "$") -> None:
    if not isinstance(schema, dict) or not schema:
        raise AssertionError(f"{path}: outputSchema must be a non-empty object")
    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        if not schema_type or not all(isinstance(item, str) for item in schema_type):
            raise AssertionError(f"{path}: type list must be non-empty strings")
        types = set(schema_type)
    elif isinstance(schema_type, str):
        types = {schema_type}
    else:
        raise TypeError(f"{path}: missing explicit type")

    if "object" in types:
        ap = schema.get("additionalProperties")
        props = schema.get("properties")
        if ap is False:
            if not isinstance(props, dict) or not props:
                raise AssertionError(f"{path}: closed object must declare non-empty properties")
            for prop_name, prop_schema in props.items():
                _assert_closed_output_schema(prop_schema, f"{path}.properties.{prop_name}")
        elif isinstance(ap, dict) and ap:
            _assert_closed_output_schema(ap, f"{path}.additionalProperties")
            if isinstance(props, dict):
                for prop_name, prop_schema in props.items():
                    _assert_closed_output_schema(prop_schema, f"{path}.properties.{prop_name}")
        else:
            raise AssertionError(
                f"{path}: object schema must set additionalProperties to false or a closed schema"
            )

    if "array" in types:
        items = schema.get("items")
        if not isinstance(items, dict) or not items:
            raise AssertionError(f"{path}: array schema must declare closed items schema")
        _assert_closed_output_schema(items, f"{path}.items")

    unknown = types - SCALAR_TYPES - {"object", "array"}
    if unknown:
        raise AssertionError(f"{path}: unsupported schema types {sorted(unknown)}")


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    return False


def _validate_against_schema(value: Any, schema: dict[str, Any], path: str = "$") -> None:
    raw_type = schema.get("type")
    allowed_types = raw_type if isinstance(raw_type, list) else ([raw_type] if raw_type else [])
    if allowed_types and not any(_matches_type(value, item) for item in allowed_types):
        raise AssertionError(f"{path}: expected type {allowed_types}, got {type(value).__name__}")

    if "const" in schema and (type(value) is not type(schema["const"]) or value != schema["const"]):
        raise AssertionError(f"{path}: expected const {schema['const']!r}, got {value!r}")

    if "enum" in schema and not any(
        type(value) is type(item) and value == item for item in schema["enum"]
    ):
        raise AssertionError(f"{path}: value {value!r} not in enum {schema['enum']!r}")

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise AssertionError(f"{path}: string length {len(value)} < {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise AssertionError(f"{path}: string {value!r} does not match {schema['pattern']!r}")

    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and "minimum" in schema
        and value < schema["minimum"]
    ):
        raise AssertionError(f"{path}: value {value!r} < minimum {schema['minimum']!r}")

    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for req_key in schema.get("required") or ():
            if req_key not in value:
                raise AssertionError(f"{path}: missing required key {req_key!r}")
        ap = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in props:
                _validate_against_schema(item, props[key], f"{path}.{key}")
            elif ap is False:
                raise AssertionError(f"{path}: unexpected additional property {key!r}")
            elif isinstance(ap, dict):
                _validate_against_schema(item, ap, f"{path}.{key}")

    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        for idx, item in enumerate(value):
            _validate_against_schema(item, schema["items"], f"{path}[{idx}]")


def _validate_output(value: Any, schema: dict[str, Any], op_id: str) -> None:
    _validate_against_schema(value, schema, f"$.{op_id}")
    if _Draft202012Validator is not None:
        _Draft202012Validator(schema).validate(value)


def _resolve_operations(manifest: dict[str, Any]) -> dict[str, Any]:
    if str(SRC_DIR) not in sys.path:
        sys.path.insert(0, str(SRC_DIR))
    resolved: dict[str, Any] = {}
    for op in manifest["operations"]:
        rel_path, symbol = op["runtimeRef"].split(":", 1)
        if not rel_path.startswith("src/urtlog/"):
            raise AssertionError(rel_path)
        mod_name = rel_path.removeprefix("src/").removesuffix(".py").replace("/", ".")
        module = importlib.import_module(mod_name)
        target = getattr(module, symbol, None)
        if not callable(target):
            raise TypeError(f"{op['runtimeRef']} is not callable")
        params = set(inspect.signature(target).parameters)
        if not set(op["inputSchema"]["required"]).issubset(params):
            raise AssertionError(f"{op['id']} required params mismatch")
        if not set(op["inputSchema"]["properties"]).issubset(params):
            raise AssertionError(f"{op['id']} declared params mismatch")
        resolved[op["id"]] = target
    return resolved


class UrtlogDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "uritime-urtlog")
        self.assertEqual(manifest["repository"], "https://github.com/uritime/urtlog")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 6)
        ids = [op["id"] for op in ops]
        uris = [op["uri"] for op in ops]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(uris), len(set(uris)))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://uritime-urtlog/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)
            _assert_closed_output_schema(op["outputSchema"], f"$.{op['id']}.outputSchema")
            if _Draft202012Validator is not None:
                _Draft202012Validator.check_schema(op["outputSchema"])

    def test_runtime_refs_resolve_match_signatures_and_validate_live_outputs(self) -> None:
        manifest = _load_strict(MANIFEST_PATH)
        schemas = {op["id"]: op["outputSchema"] for op in manifest["operations"]}
        resolved = _resolve_operations(manifest)

        ev_attr = resolved["classify_evidence"](
            {"event_id": "e1", "task_id": "t1", "status": "succeeded", "at_us": 123456},
            ticket_id="ticket-339",
            candidate_key="cand-a",
        )
        ev_unattr = resolved["classify_evidence"](
            {"event_id": "e2", "task_id": "t2", "status": "completed"}
        )
        _validate_output(ev_attr, schemas["classify_evidence"], "classify_evidence")
        _validate_output(ev_unattr, schemas["classify_evidence"], "classify_evidence")

        empty_summary = resolved["summarise_evidence"]([])
        populated_summary = resolved["summarise_evidence"]([ev_attr, ev_unattr])
        self.assertEqual(empty_summary["schema"], "urtlog.ticket-evidence/v1.summary")
        self.assertEqual(empty_summary["evidence"], 0)
        _validate_output(empty_summary, schemas["summarise_evidence"], "summarise_evidence")
        _validate_output(populated_summary, schemas["summarise_evidence"], "summarise_evidence")

        catalog = resolved["vocabulary_catalog"]({})
        self.assertIs(catalog["execution_authorized"], False)
        _validate_output(catalog, schemas["vocabulary_catalog"], "vocabulary_catalog")

        classified = resolved["classify_vocabulary"](
            {
                "items": [
                    {"domain": "execution_state", "value": "in_progress", "source": "planfile"},
                    {"domain": "provider", "value": "unknown-vendor"},
                ]
            }
        )
        self.assertIs(classified["execution_authorized"], False)
        self.assertEqual(len(classified["quarantined"]), 1)
        _validate_output(classified, schemas["classify_vocabulary"], "classify_vocabulary")

        subject_kind = resolved["infer_subject_kind"]("proc://uribus/events/query")
        risk_class = resolved["infer_risk_class"]("read")
        self.assertEqual(subject_kind, "service")
        self.assertEqual(risk_class, "read_only")
        _validate_output(subject_kind, schemas["infer_subject_kind"], "infer_subject_kind")
        _validate_output(risk_class, schemas["infer_risk_class"], "infer_risk_class")

        unexpected = dict(empty_summary, extra_unexpected_field=True)
        with self.assertRaises(AssertionError):
            _validate_against_schema(unexpected, schemas["summarise_evidence"], "$.summarise")


if __name__ == "__main__":
    unittest.main()
