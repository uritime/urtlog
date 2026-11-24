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
    ("wellmanifest/merge", "S3"),
    ("wellmanifest/new-project", "S3"),
    ("wellmanifest/ticket-lifecycle", "S3"),
    ("wellmanifest/validation-attestation", "S3"),
    ("wellmanifest/worktrees", "S2"),
])
def test_pack_matches_its_reviewed_evidence_level(pack, measured_level):
    adoption = json.loads((GOVERNANCE / "standard-adoption.json").read_text())
    levels = {item["id"]: item["level"] for item in adoption["adoptions"]}
    assert levels[pack] == measured_level


@pytest.mark.parametrize("drift", ["revision", "uri", "sha256"])
def test_domain_verifier_rejects_drift_before_running_suite(tmp_path, monkeypatch, drift):
    import hashlib

    monkeypatch.syspath_prepend(str(ROOT / "infra"))
    import check_standard_domains as verifier

    revision = "a" * 40
    schema = tmp_path / "standard/merge-decision.schema.json"
    schema.parent.mkdir()
    schema.write_bytes(b"{}")
    evidence = {
        "level": "S0",
        "uri": f"https://github.com/wellmanifest/merge/blob/{revision}/standard/merge-decision.schema.json",
        "sha256": hashlib.sha256(schema.read_bytes()).hexdigest(),
    }
    adoption = {"id": "wellmanifest/merge", "revision": revision, "evidence": [evidence]}
    if drift == "revision":
        adoption["revision"] = "b" * 40
    else:
        evidence[drift] = "wrong"
    manifest = tmp_path / "adoption.json"
    manifest.write_text(json.dumps({"adoptions": [adoption]}))
    monkeypatch.setattr(verifier, "ADOPTION", manifest)
    monkeypatch.setattr(sys, "argv", ["check_standard_domains.py", "merge", str(tmp_path)])

    def read_git(command, **kwargs):
        if command == ["git", "rev-parse", "HEAD"]:
            return revision
        assert command == ["git", "status", "--porcelain"]
        return b""

    monkeypatch.setattr(subprocess, "check_output", read_git)
    error = "expected revision" if drift == "revision" else "schema URI or SHA-256"
    with pytest.raises(SystemExit, match=error):
        verifier.main()
