PHISHGUARD AI — PHASE 8 PREPARATION (not yet run on real data)

Extract this update into the EXISTING project root, containing phishguard,
tests, docs, data, results_phase6, results_phase7 and results_phase7_audit.
The update only adds Phase 8 files. No new dependencies or datasets.
Preserve all original Phase 1–7 source files and outputs. Do not replace
previous manifests or rerun Phase 7 to reconstruct an "original" manifest.

1. In Windows CMD, from the project root:

.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m phishguard.phase8 verify

Verify mode checks original Phase 7 aggregate output files, audit and
code/protocol identities only. It does not fit or check the raw datasets.

2. Read docs/PROTOCOL_PHASE8.md. After accepting the original count-inferred
label mapping and verifying the reference, run the following single command:

.venv\Scripts\python.exe -m phishguard.phase8 evaluate --train data\PhiUSIIL_Phishing_URL_Dataset.csv --phishstorm data\phishstorm\urlset.csv.zip --urlphish data\urlphish\URL-Phish.csv --wangchuk "data\wangchuk\Phishing URL dataset\dataset2.csv" --accept-count-inferred-labels

This repeats the reviewed Phase 7 source-only fits, checks thresholds,
all 24 calibration and all 6 target policy metrics, then computes
conditional domain-cluster bootstrap intervals (2,000 joint resamples).
The original Phase 7 models were not retained; even matching aggregate
metrics do not prove identical per-URL predictions. No target tuning.
If the gate stops, keep the console message and any partial folder.
Do not rerun repeatedly or change seeds/tolerances to force agreement.

3. Review the outputs:

type results_phase8\primary_result.json
explorer results_phase8

Send the complete results_phase8 aggregate folder (zip it) for review.
It contains replay_metrics.csv, bootstrap_intervals.csv,
paired_contrasts.csv, domain_summary.csv, prevalence_scenarios.csv,
primary_result.json, comparison.png and manifest.json. No raw URLs or
per-domain identities, model files or row-level predictions are saved.
No live URL visits or DNS lookups.

Do not publish or update the article before reviewing actual results.
Phase 8 is retrospective; not new independent validation.
