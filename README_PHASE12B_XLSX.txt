PHISHGUARD AI -- Phase 12B workbook inspection only
The verified source has XLSX files rather than CSV. This patch does NOT
require a new dependency, and never opens Excel, follows hyperlinks,
executes formulas, or extracts images. All previous artifacts preserved.

Windows CMD in existing project:
  .venv\Scripts\python.exe -m pytest -q
  .venv\Scripts\python.exe -m phishguard.phase12b_xlsx verify
  .venv\Scripts\python.exe -m phishguard.phase12b_xlsx inspect --archive "%USERPROFILE%\Downloads\Phishing dataset.zip"

Send the printed aggregate output or:
  type results_phase12b_xlsx\workbook_inspection.json
Do not send the original archive, URL tables or any individual URLs.
Class tokens are unmapped, and filename/sheet hints are non-authoritative.
No model fitting/scoring command in this patch.
