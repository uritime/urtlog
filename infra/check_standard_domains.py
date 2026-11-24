"""Run a pinned WellManifest domain suite against URTLog's adoption record."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


ADOPTION = Path(__file__).resolve().parents[1] / ".governance/standard-adoption.json"
DOMAINS = {
    "merge": ("standard/merge-decision.schema.json", "standard/conformance.py", "--all"),
    "validation-attestation": (
        "schemas/validation-attestation.schema.json", "src/attestation_check.py", "self-test",
    ),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", choices=DOMAINS)
    parser.add_argument("checkout", type=Path, help="clean checkout of the declared revision")
    args = parser.parse_args()
    root = args.checkout.resolve()
    pack = f"wellmanifest/{args.domain}"
    entries = [row for row in json.loads(ADOPTION.read_text())["adoptions"] if row["id"] == pack]
    if len(entries) != 1:
        sys.exit(f"{pack}: expected exactly one adoption record")
    record = entries[0]
    revision = record["revision"]
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if not re.fullmatch("[0-9a-f]{40}", revision) or head != revision:
        sys.exit(f"{pack}: expected revision {revision}, checkout has {head}")
    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=root)
    if dirty:
        sys.exit(f"{pack}: domain checkout has local changes")

    schema, checker, command = DOMAINS[args.domain]
    proof = {
        "level": "S0",
        "uri": f"https://github.com/{pack}/blob/{revision}/{schema}",
        "sha256": hashlib.sha256((root / schema).read_bytes()).hexdigest(),
    }
    if [item for item in record["evidence"] if item["level"] == "S0"] != [proof]:
        sys.exit(f"{pack}: schema URI or SHA-256 differs from the S0 evidence")
    return subprocess.run([sys.executable, "-B", checker, command], cwd=root).returncode


if __name__ == "__main__":
    raise SystemExit(main())
