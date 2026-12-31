PHISHGUARD AI — Phase 4 research console (Windows CMD)
====================================================
This additive update does not change app/dashboard.py or any experiment output.
No new Python package or external AI service is needed in the original venv.

Run from the existing project folder, one command at a time:
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m streamlit run app/dashboard_v3.py --server.address 127.0.0.1 --server.port 8502 --browser.gatherUsageStats false --theme.base dark --theme.primaryColor "#35B9A6"

Open http://127.0.0.1:8502 in your browser if it does not open automatically.
Use Overview, URL analysis, Model comparison, and Research records.
For a benign synthetic smoke test, enter https://example.org/sample.
Scores are research outputs, not guarantees or calibrated probabilities.
All four original Phase 3A models are compared without training, tuning,
ensemble voting or calling an AI service. URLs are never visited or fetched.
Use the original results_phase3, results_phase3b, results_phase3b_audit
folders. Aggregate artifact bytes match the reviewed output hashes, and
only the original joblib model files are loaded after verifying their hashes.
If a file differs or is missing, preserve it; do not bypass verification.
A second run may generate different serialization bytes; this console is
specific to the reviewed original run, not a generic model uploader.
To stop the local server press Ctrl+C in CMD.

AI assistance: ChatGPT drafted the dashboard code and tests.
