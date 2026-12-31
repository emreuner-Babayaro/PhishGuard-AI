PHISHGUARD AI PHASE 3B — Windows CMD
=================================
Additive update to Phase 3A. Read docs/PROTOCOL_PHASE3B.md before evaluation.
Get URL-Phish version 2 from https://data.mendeley.com/datasets/65z9twcx3r/2
DOI 10.17632/65z9twcx3r.2. Save the original CSV without editing as:
data\urlphish\URL-Phish.csv
Never visit the listed URLs. Do not upload the raw URL dataset publicly.

From your existing project folder:
.venv\Scripts\python.exe -m pytest -q

AUDIT ONLY (no model predictions):
.venv\Scripts\python.exe -m phishguard.phase3b audit --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv

Send results_phase3b_audit\audit.json, cohorts.csv, structure_shares.csv.
Review the audit before evaluation. If the audit fails, keep all files and
send the exact error; do not edit data, class labels, or eligibility criteria.

After audit review, the frozen evaluation is:
.venv\Scripts\python.exe -m phishguard.phase3b evaluate --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv

This uses the four unchanged locally trained Phase 3A model files in
results_phase3\models. Results go into results_phase3b. No retraining.
