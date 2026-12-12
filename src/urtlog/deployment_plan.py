"""Prepare an exact URTLog node deployment plan without changing the runtime."""

from __future__ import annotations

import argparse
from copy import deepcopy
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
import subprocess
from typing import Any

from .release import _git, verify_release


def _digest(document: dict[str, Any]) -> str:
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return "sha256:" + sha256(encoded.encode()).hexdigest()


def machine_binding_digest(machine_id: str) -> str:
    """Derive a service-specific host identity without exposing the machine ID."""
    if not re.fullmatch(r"[a-f0-9]{32}", machine_id) or not int(machine_id, 16):
        raise ValueError("Invalid system machine ID")
    return "sha256:" + hmac.new(bytes.fromhex(machine_id), b"uritime/urtlog/deployment", "sha256").hexdigest()


def _bound_node(
    definition: dict[str, Any], inventory: dict[str, Any], trusted_digest: str, node_ref: str, machine_digest: str,
) -> dict[str, Any]:
    empty_digest = "sha256:" + "0" * 64
    if trusted_digest == empty_digest or _digest(inventory) != trusted_digest:
        raise ValueError("Trusted binding digest does not match the executor inventory")
    target = definition["target"]
    if target["bindingRef"] != inventory["bindingRef"] or target["bindingDigest"] not in (empty_digest, trusted_digest):
        raise ValueError("Inventory differs from the deployment target binding")

    nodes = inventory["nodes"]
    declared = definition["automation"]["fleetTargets"]
    coordinates = ("nodeRef", "bindingRef", "runtime")
    inventory_nodes = {tuple(node[key] for key in coordinates) for node in nodes}
    declared_nodes = {tuple(node[key] for key in coordinates) for node in declared}
    if len(inventory_nodes) != len(nodes) or len(declared_nodes) != len(declared) or inventory_nodes != declared_nodes:
        raise ValueError("Inventory differs from the declared fleet")
    matches = [node for node in nodes if node["nodeRef"] == node_ref]
    if len(matches) != 1 or matches[0]["machineDigest"] != machine_digest:
        raise ValueError("Selected deployment node does not match this host")
    node = matches[0]
    if node["runtime"] != "systemd" or node["unit"] != "uritime-urtlog-api.service":
        raise ValueError("Selected node does not bind the URTLog systemd service")
    return {key: node[key] for key in (*coordinates, "unit", "machineDigest")}


def build_deployment_plan(
    repository: Path, definition: dict[str, Any], inventory: dict[str, Any], trusted_digest: str,
    node_ref: str, machine_digest: str, revision: str, candidate: Path, active_revision: str, rollback: Path,
) -> dict[str, Any]:
    """Resolve deployment inputs before the controller obtains an independent plan grant."""
    authority = definition["authority"]
    if (
        definition["schema"] != "wellmanifest.deployment/v1"
        or definition["environment"] != "production"
        or definition["apply"]["executor"]["adapter"] != "systemd-user-reconciler"
        or authority["mode"] != "external-grant"
        or authority["bindExactPlanHash"] is not True
        or authority["invalidateOnInputChange"] is not True
        or authority["singleUse"] is not True
    ):
        raise ValueError("Deployment definition does not use a single-use external plan grant")
    node = _bound_node(definition, inventory, trusted_digest, node_ref, machine_digest)
    origin = _git(repository, "remote", "get-url", "origin").decode().strip()
    if origin.startswith("git@github.com:"):
        origin = "https://github.com/" + origin.split(":", 1)[1]
    if origin.removesuffix(".git") != definition["source"]["repository"]:
        raise ValueError("Git origin differs from the declared release source")
    artifact_digest = verify_release(repository, revision, candidate)
    rollback_digest = verify_release(repository, active_revision, rollback)
    _git(repository, "merge-base", "--is-ancestor", active_revision, revision)

    resolved = deepcopy(definition)
    resolved["version"] = (candidate / "VERSION").read_text(encoding="utf-8").strip()
    resolved["source"].update(
        revision=revision, artifactDigest=artifact_digest, entrypoint="src/urtlog/cli.py",
    )
    resolved["target"]["bindingDigest"] = trusted_digest
    inputs = {
        "deploymentId": resolved["id"],
        "definitionDigest": _digest(resolved),
        "version": resolved["version"],
        "source": {key: resolved["source"][key] for key in ("ref", "repository", "revision", "artifactDigest", "entrypoint")},
        "target": {"bindingRef": resolved["target"]["bindingRef"], "bindingDigest": trusted_digest},
        "node": node,
        "expectedActive": {"revision": active_revision, "artifactDigest": rollback_digest},
    }
    plan = {
        **inputs,
        "inputHash": _digest(inputs),
        "steps": ["confirm-active", "activate-immutable-release", "verify-release", "rollback-on-failure"],
        "execution_authorized": False,
    }
    return {**plan, "planHash": _digest(plan)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, type=Path)
    parser.add_argument("--definition", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path, help="Fleet inventory provisioned by the executor")
    parser.add_argument("--binding-digest", required=True, help="Independent SHA-256 pin for canonical inventory JSON")
    parser.add_argument("--node", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--active-revision", required=True)
    parser.add_argument("--rollback", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        plan = build_deployment_plan(
            args.repository,
            json.loads(args.definition.read_bytes()),
            json.loads(args.inventory.read_bytes()),
            args.binding_digest,
            args.node,
            machine_binding_digest(Path("/etc/machine-id").read_text().strip()),
            args.revision, args.candidate, args.active_revision, args.rollback,
        )
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Deployment preflight failed: {exc}\n")
    print(json.dumps(plan, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
