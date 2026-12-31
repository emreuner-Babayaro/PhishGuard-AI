Phase 7 — pre-inference audit only
Extract this patch into your existing PhishGuard project root.
It requires the earlier Phase 7 preparation patch and original Phase 1–6
files. It verifies earlier hashes and refuses to overwrite existing output.

Windows CMD (one line):
.venv\Scripts\python.exe -m phishguard.phase7_audit --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv --wangchuk "data\wangchuk\Phishing URL dataset\dataset2.csv"

Review results_phase7_audit:
  labels.csv, known_root_check.csv, cohorts.csv, overlap.csv,
  structure_shares.csv, audit.json.
No URLs are visited. No raw URL strings are exported. No models are fitted
or scored. Wangchuk label semantics are inferred from the unequal
published counts; review before authorizing an evaluation.
