PHISHGUARD AI -- Phase 12A protocol 1.1 (new files only)
Do not delete results_phase12_audit or run the original phase12a screen.
The new module checks the exact previous audit and reuses its cohorts.
No dependency upgrades needed if the Phase 9 pipeline already worked.
The supplemental requirements file documents direct dependencies.

Windows CMD, in the existing project:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase12a_v11 verify
  .venv\Scripts\python.exe -m phishguard.phase12a_v11 audit
  type results_phase12a_v11_audit\cohorts.csv
  type results_phase12a_v11_audit\structure_shares.csv

Send revised audit hash and outputs for review. Do not score until reviewed.
After review ONLY, use the revised audit hash:
  .venv\Scripts\python.exe -m phishguard.phase12a_v11 screen --audit-sha256 REVIEWED_HASH
For complete .partial output only:
  .venv\Scripts\python.exe -m phishguard.phase12a_v11 finalize --out results_phase12a_v11_audit
or --out results_phase12a_v11_screen for complete screening output.
No historical test scoring or operating threshold derived from selection.
