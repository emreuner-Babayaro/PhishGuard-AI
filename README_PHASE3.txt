PHISHGUARD AI PHASE 3A — Windows CMD
==================================

This patch is additive. It adds new files only; the existing Phase 2 +
PhishStorm update must already be present. Do not delete the original project,
datasets or results. Read docs/PROTOCOL_PHASE3.md BEFORE running.

In the existing project folder and virtual environment:

.venv\Scripts\python.exe -m pytest -q

.venv\Scripts\python.exe -m phishguard.phase3 --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip

The original v1.1 manifest should be in results\manifest.json.
No download is needed if both datasets and that file are present.
The experiment will create results_phase3, not replace any prior output.
The terminal prints progress during training. If it stops, preserve the
partial folder and send the error; do not silently change data or protocol.

After completion, send results_phase3\internal_summary.csv,
external_metrics.csv, leakage.csv, manifest.json, and external_comparison.png.
Avoid uploading data archives, virtual environments and generated model files
to a public repo. Review the original and updated protocols first.
The external comparison is exploratory; a new independent dataset is still
required to confirm any apparent improvement.
