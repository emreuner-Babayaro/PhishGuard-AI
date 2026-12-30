PHASE 9.1 PRE-INFERENCE AUDIT AMENDMENT
Extract all files into the project root. No existing file is replaced.
Do not redownload metadata, delete results_phase9_audit, or change Phase 9.0.
From the Windows project directory:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase9_revision audit
  type results_phase9_1_audit\cohorts.csv
  type results_phase9_1_audit\gap.csv
Send only aggregate output and the audit SHA-256. No raw metadata.
This verifies original results and rebuilds the original frozen test cohorts;
it does not perform model scoring or training. If ineligible or mismatch,
stop and report it. Do not rerun into an existing output directory.
