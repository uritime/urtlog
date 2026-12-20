# Ticket 284 Verification Evidence

- Scope: Add optional `apifit` read-only CLI preview profile (`src/urtlog/apifit_ask.py`), offline wheel contract (`tests/apifit/requirements.txt`), and regression/live tests (`tests/test_apifit_ask.py`).
- Deliverable files:
  - `src/urtlog/apifit_ask.py`
  - `tests/apifit/requirements.txt`
  - `tests/test_apifit_ask.py`
  - `project/ticket-284/README.md`
  - `project/ticket-284/intent.json`
  - `project/ticket-284/evidence.md`
- Checks run after final edit:
  - `code2llm src/urtlog/apifit_ask.py --refactor -f toon`
  - `PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider -p no:wellmanifest_governance tests/test_apifit_ask.py tests/test_storage_benchmark.py`
  - `PYTHONPATH=src:<apifit-proto> python3 -m pytest -q -p no:cacheprovider -p no:wellmanifest_governance tests/test_apifit_ask.py`
  - `./project/governance-check.sh` and `./project/governance-check.sh --actor ci`
  - `wellman check`
