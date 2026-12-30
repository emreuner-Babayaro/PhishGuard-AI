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

## Phase 5 and Phase 6 exploratory updates

The original aggregate outputs for both phases are included, preserving their bytes. These experiments require the exact three earlier dataset files and pinned source dependencies. Phase 5 checks previous source/data hashes. Phase 6 additionally verifies the original Phase 5 manifest SHA-256. Use the same local project and read the phase protocols before running; use new output paths to avoid overwriting original artifacts.

~~~sh
python -m phishguard.phase5 audit --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --urlphish data/urlphish/URL-Phish.csv --audit-dir results_rerun_phase5_audit
python -m phishguard.phase5 evaluate --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --urlphish data/urlphish/URL-Phish.csv --audit-dir results_rerun_phase5_audit --out results_rerun_phase5
~~~

For Phase 6, the original reviewed Phase 5 manifest is included at results_phase5/manifest.json. The phase verifies it and recomputes Phase 5 input checks; do not substitute a fresh Phase 5 manifest if its hash differs.

~~~sh
python -m phishguard.phase6 audit --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --urlphish data/urlphish/URL-Phish.csv --audit-dir results_rerun_phase6_audit
python -m phishguard.phase6 evaluate --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --urlphish data/urlphish/URL-Phish.csv --audit-dir results_rerun_phase6_audit --out results_rerun_phase6
~~~

Review the audit before each evaluation. New fits are not guaranteed to have identical numeric outcomes across platforms. No Phase 5/6 models are retained; the included manifests and aggregate outputs are evidence of the recorded historical runs, not a live classifier. Original comparison.png and standalone audit.json files are not part of the public archive; comparison_review.png is a derived visualization of the verified results.


## Phase 7: fourth-corpus evaluation

Obtain Wangchuk (2026), version 1, from https://doi.org/10.17632/3jddhy2f6s.1. The exact extracted dataset2.csv is required, with SHA-256 fccce1a99282b3cd8a1fe08fa83350fe44f7afc4c8889a6d0a94ef9c4d7897e3 (as recorded in the author's run). The existing three exact source files, pinned dependencies, original Phase 6 manifest, and unchanged code/protocol files are required. Retain the original audit and result folders. Run the commands in a separate working copy; these example paths prevent replacement of the published outputs.

~~~sh
python -m phishguard.phase7_inspect --data "data/wangchuk/Phishing URL dataset/dataset2.csv"
python -m phishguard.phase7_audit --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --urlphish data/urlphish/URL-Phish.csv --wangchuk "data/wangchuk/Phishing URL dataset/dataset2.csv" --out results_rerun_phase7_audit
~~~

Review labels, overlap, cohort eligibility and structure; count-inferred label semantics are a limitation. Only after reviewing and accepting that mapping:

~~~sh
python -m phishguard.phase7 --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --urlphish data/urlphish/URL-Phish.csv --wangchuk "data/wangchuk/Phishing URL dataset/dataset2.csv" --audit-dir results_rerun_phase7_audit --out results_rerun_phase7 --accept-count-inferred-labels
~~~

Original aggregate outputs and audit are included byte-for-byte. Both models and all thresholds are frozen before target scoring; temporary model binaries are not retained. The output manifest records hashes and counts. Do not override integrity checks or change the prespecified configuration in response to this previously observed result. Re-runs are new runs; platform and dependency variation may change results. See RESULTS_PHASE7.md for artifact verification scope.


## Phase 8: conditional replay and domain-cluster uncertainty

Retain the original Phase 6 and 7 records and the original Phase 7 audit with exact bytes. Phase 8 does not require retained Phase 7 model files, but it requires all four exact original raw data files and the pinned dependencies for replay. Review PROTOCOL_PHASE8.md. Use the same local project root and independent output directory. The reference verification command alone performs no training or dataset checks.

~~~sh
python -m phishguard.phase8 verify
python -m phishguard.phase8 evaluate --train data/PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data/phishstorm/urlset.csv.zip --urlphish data/urlphish/URL-Phish.csv --wangchuk "data/wangchuk/Phishing URL dataset/dataset2.csv" --accept-count-inferred-labels --out results_phase8_rerun
~~~

Only accept the count-inferred mapping after reviewing evidence. The fixed pre-inference audit, source code and original thresholds must be retained. A mismatch stops before bootstrap; do not bypass integrity checks, change tolerance or silently adjust thresholds. Both recreated model hashes are recorded; match of aggregate outcomes is not individual prediction identity. All resampling occurs locally. Preserve the original results_phase8 files rather than overwrite them.

The release contains six original hashed CSV/JSON outputs and the original final manifest. The original comparison.png is not included because image transfer supplied WebP; comparison_review.png is derived from the interval CSV. Its name is intentionally different and the original manifest has not been modified. See RESULTS_PHASE8.md for verification boundaries; no independent raw-data rerun was performed for this release.


## Phase 9 chronology

Read PROTOCOL_PHASE9.md, PROTOCOL_PHASE9_1.md and PROTOCOL_PHASE9_2.md. The original failed audit and the revised audit are immutable recorded results. Exact replay of Phase 9.1/9.2 needs the pinned metadata and the original Phase 8 comparison.png matching the prior manifest. The original Phase 8 PNG is absent from the public archive; the derived PNG is not a substitute. Keep metadata private; no webpage is fetched from its listed URLs. For a new evaluation with the exact verified inputs and original audits, use a separate output path:
 
~~~sh
python -m pytest -q
python -m phishguard.phase9 acquire
python -m phishguard.phase9_evaluate evaluate --out results_phase9_2_rerun
~~~

Do not bypass checks, alter prior files, or overwrite original output directories. This release does not include the raw data or manuscript. See RESULTS_PHASE9.md for scope and limitations.


## Phase 10: predetermined seed sensitivity

Read PROTOCOL_PHASE10.md. The original Phase 9.0, 9.1 and 9.2 outputs, the exact pinned PhreshPhish metadata, pinned libraries and the original Phase 8 comparison.png are required for the same cohort reconstruction. Phase 10 verify alone checks the original Phase 9.2 aggregate/code reference; it does not read raw data. For a new run with exact inputs, preserve the completed output:

~~~sh
python -m phishguard.phase10 verify
python -m phishguard.phase10 evaluate --out results_phase10_rerun
~~~

The code freezes all ten models before either future period; no seed selection is allowed. The original Windows run saved the intact final manifest and outputs to a partial directory, which was renamed only after hash verification. A partial directory without complete verified artifacts must not be represented as completed. No raw metadata, model binary, individual prediction or manuscript is bundled. The public archive omits the original Phase 8 PNG, so exact full replay of the private audit requires that file. See RESULTS_PHASE10.md.
