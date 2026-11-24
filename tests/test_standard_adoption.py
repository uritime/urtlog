"""Check the application's measured adoption while hosted S4 protection is pending."""
import json
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
GOVERNANCE = ROOT / ".governance"
PACKS_AWAITING_PROTECTION = (
    "wellmanifest/new-project", "wellmanifest/git-lifecycle",
    "wellmanifest/merge", "wellmanifest/validation-attestation",
)


def test_baseline_has_only_documented_hosted_protection_gaps():
    result = subprocess.run(
        [sys.executable, str(GOVERNANCE / "standard_pack_check.py"),
         "--root", str(ROOT), "--strict", "--format", "json"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode in (0, 1), result.stderr or result.stdout
    audit = json.loads(result.stdout)
    assert audit["profile"] == "baseline"
    # PLF-29785 tracks these four requirements. Every other finding is a regression.
    allowed = {("STD-PACK-LEVEL", f"profile requires {pack} at S4") for pack in PACKS_AWAITING_PROTECTION}
    unexpected = [f for f in audit["findings"] if (f["code"], f["message"]) not in allowed]
    assert not unexpected, unexpected


# Update an expectation only alongside independent evidence for a new level.
@pytest.mark.parametrize(("pack", "measured_level"), [
    ("wellmanifest/docs", "S2"),
    ("wellmanifest/git-lifecycle", "S3"),
    ("wellmanifest/merge", "S0"),
    ("wellmanifest/new-project", "S3"),
    ("wellmanifest/ticket-lifecycle", "S3"),
    ("wellmanifest/validation-attestation", "S0"),
    ("wellmanifest/worktrees", "S2"),
])
def test_pack_matches_its_reviewed_evidence_level(pack, measured_level):
    adoption = json.loads((GOVERNANCE / "standard-adoption.json").read_text())
    levels = {item["id"]: item["level"] for item in adoption["adoptions"]}
    assert levels[pack] == measured_level
