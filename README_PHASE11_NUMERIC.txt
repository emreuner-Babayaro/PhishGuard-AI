Phase 11D calibration-only numerical diagnostic. Adds new files only.
Keep all previous results, including both failed Phase 11 partial folders.
Run in the original Windows CMD project:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase11_numeric verify
  .venv\Scripts\python.exe -m phishguard.phase11_numeric diagnose
  type results_phase11_numeric\primary_result.json
The diagnose command fits the ten original models once each, then compares
parallel and serial inference on the original calibration data only.
No test inference, threshold selection, or new Phase 11 result. Preserve all
files if a gate fails. If only the final rename fails and all files and the
manifest exist, use:
  .venv\Scripts\python.exe -m phishguard.phase11_numeric finalize
Share only results_phase11_numeric, not raw data or models.
