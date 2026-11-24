"""Keep the application's measured WellManifest baseline from silently regressing."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
GOVERNANCE = ROOT / ".governance"
# PLF-29785 tracks the hosted S4 requirement for these four packs.
BELOW_S4 = {
    "wellmanifest/new-project": "S3",
    "wellmanifest/git-lifecycle": "S3",
    "wellmanifest/merge": "S0",
    "wellmanifest/validation-attestation": "S0",
}


def test_baseline_retains_adoption_evidence():
    result = subprocess.run(
        [sys.executable, str(GOVERNANCE / "standard_pack_check.py"),
         "--root", str(ROOT), "--strict", "--format", "json"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode in (0, 1), result.stderr or result.stdout
    audit = json.loads(result.stdout)
    assert audit["profile"] == "baseline"
    allowed = {("STD-PACK-LEVEL", f"profile requires {pack} at S4") for pack in BELOW_S4}
    unexpected = [f for f in audit["findings"] if (f["code"], f["message"]) not in allowed]
    assert not unexpected, unexpected

    adoption = json.loads((GOVERNANCE / "standard-adoption.json").read_text())
    levels = {item["id"]: item["level"] for item in adoption["adoptions"]}
    for pack, floor in BELOW_S4.items():
        assert int(levels[pack][1:]) >= int(floor[1:]), (pack, levels[pack], floor)
