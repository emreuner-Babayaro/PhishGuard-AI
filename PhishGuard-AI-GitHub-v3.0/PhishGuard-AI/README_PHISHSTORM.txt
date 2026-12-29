Extract these files into the EXISTING Phase 2 project root (the folder that
contains app, data, docs, phishguard, tests, results, and .venv). This patch adds
four files; it does not replace the training code, model, or old results.

1. Read docs/PROTOCOL_PHISHSTORM.md before running any external predictions.
2. In Phase 2 CMD, create data\phishstorm using mkdir data\phishstorm.
3. Copy the ORIGINAL urlset.csv.zip into data\phishstorm\ (do not extract it).
4. Run:
   .venv\Scripts\python.exe -m pytest -q
5. If all 13 tests pass, then run:
   .venv\Scripts\python.exe -m phishguard.phishstorm --phishstorm data\phishstorm\urlset.csv.zip --train data\PhiUSIIL_Phishing_URL_Dataset.csv
6. The results_phishstorm folder contains the new outputs. Share only the
   metrics.csv, manifest.json, structure_shares.csv, structure_features.csv,
   and structure.png. Do not open or click raw dataset URLs.
No external predictions were run by the patch author.
