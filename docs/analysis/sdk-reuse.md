---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "sdk-reuse",
  "kind": "analysis",
  "version": 1,
  "title": "Odczyt operacji dwóch niezależnych producentów",
  "status": "accepted",
  "owner": "uritime/urtlog",
  "created": "2026-11-28",
  "updated": "2026-11-28",
  "review_after": "2027-02-28",
  "source_revision": "4e0c6de79ed02af795bd4f9d09d209e450f249ad",
  "scope": "repository",
  "affected_repositories": [
    "uritime/urtlog"
  ],
  "evidence": [
    "https://github.com/uritime/urtlog/blob/4e0c6de79ed02af795bd4f9d09d209e450f249ad/src/urtlog/sdk.py",
    "https://github.com/wellmanifest/report/blob/4dd50399fa2ddc6f53b9f0255696bb627f88c89e/models/report-manifest.schema.json"
  ]
}
---

# Odczyt operacji dwóch niezależnych producentów

<!-- docs:section question -->
## Pytanie

Czy aplikacja i proces CI mogą użyć wspólnego magazynu URTLog oraz odczytać pochodzenie każdego wyniku po zamknięciu obu procesów?

<!-- docs:section scope -->
## Zakres

Test obejmuje publiczną rewizję `4e0c6de79ed02af795bd4f9d09d209e450f249ad`, lokalny dysk, syntetyczne dane oraz jedną tożsamość odczytu. Każdy producent otwiera i zamyka własnego klienta SDK.

<!-- docs:section method -->
## Odtworzenie pomiaru

W czystym środowisku Python 3.11+ z Git wykonaj poniższe polecenia. Katalog musi być pusty na początku, ponieważ test sprawdza dokładną liczbę rekordów.

```sh
python -m pip install "uritime-urtlog @ git+https://github.com/uritime/urtlog.git@4e0c6de79ed02af795bd4f9d09d209e450f249ad"
export URTLOG_STATE_DIR="$(mktemp -d)"
python - "$URTLOG_STATE_DIR" <<'PY'
import subprocess
import sys

write = """
from sys import argv
from urtlog import UrtClient
state, source, uri, input_urn, output_urn = argv[1:]
with UrtClient(state, source=source) as client:
    with client.span(uri, inputs={input_urn: {"id": 1}},
                     commissioned_by="demo", executed_by="demo") as span:
        span.commit_output(output_urn, {"ok": True})
"""
operations = [
    ("shipping", "proc://shipping/parcel/weigh", "urn:demo:parcel:17", "urn:demo:weighing:17"),
    ("ci", "proc://ci/build/check", "urn:demo:source:21", "urn:demo:build:21"),
]
for operation in operations:
    subprocess.run([sys.executable, "-c", write, sys.argv[1], *operation], check=True)
PY
python - <<'PY'
import json
import subprocess

def read(*args):
    return json.loads(subprocess.check_output(["urtlog", "--principal", "demo", *args]))

rows = read("query", "--stage", "completed")
expected = {
    ("shipping", "proc://shipping/parcel/weigh", "urn:demo:parcel:17", "urn:demo:weighing:17"),
    ("ci", "proc://ci/build/check", "urn:demo:source:21", "urn:demo:build:21"),
}
assert {(r["source"], r["uri"]["raw"], r["inputs"][0]["urn"], r["outputs"][0]["urn"]) for r in rows} == expected
assert len(rows) == len({r["run_id"] for r in rows}) == 2
assert all(r["status"] == "succeeded" for r in rows)
chain = read("verify-chain")
assert chain["ok"] and chain["links"] == 8 and chain["problems"] == []
print(json.dumps({"completed": len(rows), "links": chain["links"], "sources": sorted(r["source"] for r in rows)}))
PY
```

<!-- docs:section evidence -->
## Dowód

Ostatni wiersz standardowego wyjścia, zakodowany w UTF-8 i zakończony pojedynczym LF, stanowi artefakt z testu. Jego SHA-256 jest zapisany w [manifeście raportu](sdk-reuse.report.json).

```json
{"completed": 2, "links": 8, "sources": ["ci", "shipping"]}
```

Gitleaks 8.30.1 sprawdził ten dokument i wiersz wyniku w trybie `dir`. Raport skanera zawiera pustą tablicę JSON. Manifest wiąże jej dokładne bajty z wynikiem kontroli.

<!-- docs:section facts -->
## Wynik

Obie operacje zakończyły się statusem `succeeded` i miały różne `run_id`. Po ich zakończeniu osobny proces CLI odczytał oczekiwane pary wejść i wyjść dla obu URI. Weryfikacja zwróciła osiem poprawnych ogniw oraz pustą listę problemów.

<!-- docs:section hypotheses -->
## Pytanie otwarte

Wpływ jednoczesnego pisania przez wielu producentów na opóźnienie pozostaje do zmierzenia.

<!-- docs:section limitations -->
## Ograniczenia

Procesy zapisywały kolejno na jednym hoście. Ten pomiar obejmuje użycie biblioteki i CLI. Wydajność, wdrożenie produkcyjne, HTTP, MCP i zgodność eksportu z poszczególnymi wersjami Wellmanifest Logs wymagają odrębnych testów.

<!-- docs:section recommendations -->
## Kiedy powtórzyć

Powtórz test po zmianie formatu rekordu, sposobu wyliczania łańcucha albo uprawnień odczytu. Dla wdrożenia wieloprocesowego dodaj pomiar równoczesnych zapisów na docelowym systemie plików.
