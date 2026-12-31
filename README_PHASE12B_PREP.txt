PHISHGUARD AI -- Phase 12B external archive preparation (no scoring)
Keep all old source, results, and the pre-screening addendum unchanged.
New files only; no dependency upgrades.
1. Download "Phishing dataset.zip" from the exact official version 1.0:
   https://zenodo.org/records/21379702
   (approx. 1.8 GB; do not use the newer release and do not extract or open URLs).
2. In the project Windows CMD:
   .venv\Scripts\python.exe -m pytest -q
   .venv\Scripts\python.exe -m phishguard.phase12b_prep verify
   .venv\Scripts\python.exe -m phishguard.phase12b_prep inspect --archive "%USERPROFILE%\Downloads\Phishing dataset.zip"
3. Send results_phase12b_inspect\inspection.json and manifest.json, or
   paste the aggregate inspection console output. Do not upload the raw
   data archive to chat or GitHub. No score/fitting command exists in
   this update. Table, label mapping, and exclusion audit come later.
