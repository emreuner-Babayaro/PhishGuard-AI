PHISHGUARD AI — PHASE 10
Read docs/PROTOCOL_PHASE10.md before the real run. This patch adds files only.
Extract it into the ORIGINAL project directory beside phishguard and results_phase9_2.
Keep the original Phase 8, 9.0, 9.1, and 9.2 result folders and PhreshPhish metadata.
Windows CMD, one command per line:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase10 verify
  .venv\Scripts\python.exe -m phishguard.phase10 evaluate
  type results_phase10\primary_result.json
The verify mode checks aggregate references only, not raw data.
The evaluate mode reconstructs exact cohorts, fits ten fixed seeds, freezes all
thresholds before scoring, and verifies seed 42 against Phase 9.
It may use substantial RAM because ten forests are held in memory until scoring.
Do not run other memory-intensive tasks, or change seeds after viewing results.
If any gate stops, report the error and preserve the partial/new and older results.
Send only results_phase10, not raw metadata, URLs, or the complete project.
