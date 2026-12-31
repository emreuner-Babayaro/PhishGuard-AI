Phase 11.2: separate retrospective serial-inference experiment.
Adds files only; retain all previous results and both failed Phase 11
partial directories. Read the protocol; check Claude review before evaluation.
Windows CMD:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase11_serial verify
After successful review and verification:
  .venv\Scripts\python.exe -m phishguard.phase11_serial evaluate --accept-retrospective
  type results_phase11_2\primary_result.json
  start results_phase11_2\comparison.png
May take longer due to twice-repeated serial inference. If any gate fails,
preserve all files. If only final rename fails and complete manifest exists:
  .venv\Scripts\python.exe -m phishguard.phase11_serial finalize
Do not share raw data, URLs, models, or row predictions.
