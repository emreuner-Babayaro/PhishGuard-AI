PHISHGUARD AI — Phase 12A development-only audit and screening.
Adds new files only. Keep all prior phases. Python and dependencies unchanged.
Windows CMD:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase12a verify
  .venv\Scripts\python.exe -m phishguard.phase12a audit
  type results_phase12_audit\cohorts.csv
Send audit hash and cohort output before model fitting.
After audit review, if eligible, use the exact reviewed audit hash:
  .venv\Scripts\python.exe -m phishguard.phase12a screen --audit-sha256 REVIEWED_HASH
No old test or October predictions. No real experiment results in patch.
If a final rename is blocked with a complete manifest, use:
  .venv\Scripts\python.exe -m phishguard.phase12a finalize --out results_phase12_audit
or use results_phase12_screen for the screening output.
