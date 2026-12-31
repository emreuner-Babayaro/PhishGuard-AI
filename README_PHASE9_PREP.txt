PhishGuard AI — Phase 9 temporal robustness (preparation only)
=============================================================
1. Review docs/PROTOCOL_PHASE9.md before data/model work.
2. Extract this zip into your existing project folder (beside phishguard,
   tests, and results_phase8). No existing files are replaced.
3. Windows CMD, from the project folder, one command per line:
   .venv\Scripts\python.exe -m pytest -q
   .venv\Scripts\python.exe -m phishguard.phase9 acquire
   .venv\Scripts\python.exe -m phishguard.phase9 audit
   type results_phase9_audit\cohorts.csv
   type results_phase9_audit\overlap.csv
4. Report the audit (cohorts.csv, monthly_raw.csv, monthly_retained.csv,
   overlap.csv, structure_shares.csv and audit.json). Keep data private.
5. Do not run any evaluation yet. A separate evaluation step will be
   prepared after the audit and protocol review.

Acquisition uses your existing PyArrow and requests installations. It
projects only four metadata fields from all official v1.0.1 Parquet shards
at a resolved commit SHA. Provider HTTP ranges must be honored; no automatic
full dataset download. It may take minutes depending on your connection.
A partially completed data/phreshphish/.phase9_partial folder is resumable:
re-run the SAME acquire command after a network interruption, without
deleting it. If a finished projection exists, it is verified, not replaced.
If any gate stops, report the output; do not rename/delete previous results.
The exact range behavior has not been tested against the live remote host
in the development environment; failures are possible. No real URLs from
the dataset will be opened or requested. The metadata.csv and staged
shards contain raw URL text. Do not upload them to GitHub, shared chat or
a spreadsheet; use only aggregate audit output. Do not click URLs.
Original data, model, and results directories are untouched.
