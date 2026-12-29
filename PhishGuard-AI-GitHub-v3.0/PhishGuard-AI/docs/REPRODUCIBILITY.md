# Reproduction and artifact boundaries

This repository preserves the source and the reviewed aggregate outputs. It does not ship any raw datasets, trained model binaries, virtual environment, unpublished manuscript, or personal machine paths. The report tables have not been recalculated or edited during packaging. The .gitattributes file preserves original bytes for hash-checked code, protocols and results.

## Original data files (obtain from their official sources)

- data/PhiUSIIL_Phishing_URL_Dataset.csv: original PhiUSIIL CSV, see UCI dataset 967.
- data/phishstorm/urlset.csv.zip: original PhishStorm archive, see protocol for provenance and parsing details.
- data/urlphish/URL-Phish.csv: exact URL-Phish v2 CSV (version 2, as downloaded, regardless of its original filename), see protocol.

Check recorded SHA-256 digests in the manifests. Do not open the URLs or import the raw files into applications that auto-follow links. Use the study's pinned environment.

## Re-run the initial and exploratory experiments

Run from the repository root in a new virtual environment. The following commands use Python from that environment. New output folders should not exist. Never overwrite the published aggregate outputs.

~~~sh
python -m pytest -q
python -m phishguard.experiment --data data/PhiUSIIL_Phishing_URL_Dataset.csv --out results_rerun_v11
python -m phishguard.phishstorm --phishstorm data/phishstorm/urlset.csv.zip --train data/PhiUSIIL_Phishing_URL_Dataset.csv --results results_rerun_v11 --out results_rerun_phishstorm
python -m phishguard.phase3 --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --reference results_rerun_v11 --out results_rerun_phase3
~~~

Check all fold audits and manifests. Reruns of the same method can have different file digests, library/platform behavior and latency. The recorded numbers remain the original observed outputs, not the output of these example commands.

## Frozen Phase 3B and URL analysis

The original evaluation used exact Phase 3A model bundles, with hashes recorded before prediction on URL-Phish. The model binaries are held on the original research machine, not distributed with this repository. For authorized original artifacts, preserve results_phase3/models/*.joblib with the exact filenames and bytes, and follow README_PHASE3B.txt in a separate working copy with new output directories. Never load a joblib file from an unknown source. The evaluator cannot reproduce the original frozen inference without the original bytes. A fresh fitted model is a new evaluation; it requires a separate documented protocol and frozen-artifact record. Do not turn off integrity checks to make a rerun pass.

The public dashboard deliberately supports aggregate review without these model files; it does not substitute synthetic scores for unavailable models. The older dashboard requires the original v1.1 binary and is retained for research history. The historical ISCX evaluator was not executed on a real dataset.

## User's verified local UI smoke test

December 29, 2026: Windows CMD, 31 tests passed in 13.67 s. Streamlit v3 launched at port 8502. On the reserved illustrative input https://example.org/sample, the four original models returned rounded scores 0.981, 0.985, 0.299 and 0.245 in representation order. The disagreement illustrates the known false-positive limitations, not an external validation metric or guarantee of safety. The research console reports individual experimental scores, not an ensemble or blocking decision.
