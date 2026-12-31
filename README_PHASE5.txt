PHISHGUARD AI — Phase 5 | Windows CMD
===================================
Additive patch. Keep your existing local folder, datasets, models and all
earlier results. No new dependencies. Read docs/PROTOCOL_PHASE5.md first.

1. Run the tests:
.venv\Scripts\python.exe -m pytest -q

2. Audit the three original files. No model training takes place:
.venv\Scripts\python.exe -m phishguard.phase5 audit --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv

3. Inspect the audit:
type results_phase5_audit\cohorts.csv

4. ONLY after reviewing the audit and confirming every partition is eligible:
.venv\Scripts\python.exe -m phishguard.phase5 evaluate --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv

The evaluation recomputes the audit and refuses to train if it differs.
18 new models are fitted, without changing any old model. Outputs appear in
results_phase5. Share metrics.csv, contrasts.csv, cohorts.csv, manifest.json
and comparison.png, not original data files or model binaries.

All prior corpora were already examined. This is exploratory, not fresh
independent confirmation. No model is selected or deployed from this stage.
