PHISHGUARD AI — Phase 6 (Windows CMD)

Apply additively to the same project with completed Phase 5.
Read docs/PROTOCOL_PHASE6.md. No new dependencies or downloads.

.venv\Scripts\python.exe -m pytest -q

.venv\Scripts\python.exe -m phishguard.phase6 audit --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv

type results_phase6_audit\cohorts.csv

After reviewing the eligible audit:

.venv\Scripts\python.exe -m phishguard.phase6 evaluate --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv

Six new models; 18 paired policy comparisons. The original Phase 5 manifest
and dataset identities must match. Previous models and results are untouched.
Send metrics.csv, calibration_metrics.csv, thresholds.csv, manifest.json,
cohorts.csv and comparison.png from results_phase6 for interpretation.
No independent prospective validation or probability calibration is claimed.
