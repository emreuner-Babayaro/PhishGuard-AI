Phase 7 preparation — NOT the actual experiment.
Extract these files into the existing PhishGuard root.
Download the official dataset2.csv from:
https://data.mendeley.com/datasets/3jddhy2f6s/1
Place it at data\wangchuk\dataset2.csv without modifying its bytes.

Windows CMD:
.venv\Scripts\python.exe -m phishguard.phase7_inspect --data data\wangchuk\dataset2.csv

This prints aggregate schema, row counts, candidate label counts, and SHA-256.
Do not open links in the CSV or share raw URL rows.
No training, inference, cleaning or label mapping is performed.

Optional synthetic-fixture checks:
.venv\Scripts\python.exe -m unittest discover -s tests -p test_phase7_inspect.py

Review docs/PROTOCOL_PHASE7_DRAFT.md with Claude before freezing protocol.
