PHISHGUARD AI — PHASE 11
Adds only new code, tests, protocol and review prompt; keep previous files.
Extract into original project folder beside phishguard and results_phase10.
Review docs/PROTOCOL_PHASE11.md (and Claude prompt) before real evaluation.
Windows CMD, one command per line:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase11 verify

After protocol review, and only if the above checks pass:
  .venv\Scripts\python.exe -m phishguard.phase11 evaluate --accept-retrospective
  type results_phase11\primary_result.json

The verify command checks prior aggregate artifacts and source bytes, not
raw data or predictions. Real evaluation reconstructs original Phase 10
source-only fits, compares all 20 calibration rows, freezes original
thresholds, then compares 40 target rows and 8 agreement summaries against
Phase 10. It uses the same existing numerical environment and data; no new
download, no tuning, no new independent test. Allow time and RAM for 10 models.
If final rename encounters a Windows/OneDrive PermissionError and the complete
manifest and outputs exist, close Explorer previews and run:
  .venv\Scripts\python.exe -m phishguard.phase11 finalize
This validates the partial artifact hashes and retries rename, not training.
Only share aggregate results_phase11. Do not share private metadata, raw URLs,
or the whole project. Preserve failed partial runs and report any mismatch.
