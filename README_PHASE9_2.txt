PHASE 9.2 — FUTURE-PERIOD CHRONOLOGICAL EVALUATION
Extract into your existing project directory, not a new project.
Keep Phase 9.0 and 9.1 audits, data, environment and previous results unchanged.
Windows CMD:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase9_evaluate evaluate
  type results_phase9_2\primary_result.json
  explorer results_phase9_2
Do not upload raw metadata.csv or source URL datasets. Only aggregate outputs
are created. Send primary_result.json and the aggregate CSVs or results ZIP.
No rerun against an existing output/partial directory.
