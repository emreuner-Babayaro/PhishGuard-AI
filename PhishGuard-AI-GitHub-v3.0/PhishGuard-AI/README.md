# PhishGuard AI

**Cross-dataset reliability of lexical phishing URL detection**

Independent cybersecurity research and a local, offline machine-learning research console by Emre Uner. The project examines whether high within-dataset scores transfer to other URL collections and how lexical representations affect false alarms and missed phishing records.

> Research prototype, not a production security product. No URL is visited, fetched, resolved or scanned. Scores are not calibrated probabilities or guarantees of safety.

![Recorded URL-Phish external comparison; four models at threshold 0.5](results_phase3b/comparison.webp)

## Key results

| Representation | PhiUSIIL grouped F1 | PhishStorm FPR | URL-Phish FPR | URL-Phish recall | URL-Phish F1 | URL-Phish ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| Full original | 0.9967 | 100.00% | 94.16% | 99.21% | 0.1828 | 0.4697 |
| Normalized full | 0.7876 | 99.99% | 25.59% | 88.87% | 0.4135 | 0.8730 |
| Host original | 0.7019 | 29.56% | 8.59% | 61.96% | 0.5104 | 0.8338 |
| Host lexical | 0.7350 | 25.99% | 8.36% | 67.68% | 0.5494 | 0.8637 |

PhiUSIIL: five domain-grouped CV folds (234,896 cleaned URLs). PhishStorm: 81,701 training-domain-disjoint URLs; exploratory, repeatedly inspected. URL-Phish: 93,727 URLs disjoint from both prior corpora (84,727 legitimate; 9,000 phishing), held-out dataset evaluation using frozen models. The four representations use Random Forest, seed 42, and a fixed 0.5 threshold. FPR is the share of legitimate examples flagged as phishing.

The full representation's strong internal F1 did not transfer. On URL-Phish the host-lexical representation reduced false positives from 79,779 to 7,084 but missed 2,909 phishing records versus 71 for the full-original representation. This is a trade-off, not proof of reliable deployment. Domain disjointness does not rule out common sources or campaign overlap. Dataset and class distributions differ; causal, novelty and operational claims are not established.

## Quick start: public research console

Python 3.12 (64-bit). The included historical aggregates let you open the research console immediately after dependency installation. **Raw datasets and trained model binaries are not bundled.** Overview, Model comparison and Research records work without them. Live lexical URL inference is specific to the exact original frozen model files held locally by the researcher.

Windows CMD, in the extracted repository directory:

~~~bat
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m streamlit run app/dashboard_v3.py --server.port 8502 --server.address 127.0.0.1 --theme.base dark --browser.gatherUsageStats false
~~~

Linux / macOS:

~~~sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
.venv/bin/python -m streamlit run app/dashboard_v3.py --server.port 8502 --server.address 127.0.0.1 --theme.base dark --browser.gatherUsageStats false
~~~

Open http://127.0.0.1:8502. Tests use synthetic fixtures; 31 tests passed on the original Windows research installation. No AI-service API key is required.

## Project structure

~~~
app/                       Original and v3 Streamlit dashboards
phishguard/                Data validation, features, experiments, audit and inference
tests/                     Synthetic regression / integrity tests
docs/                      Protocols, research log and reproduction instructions
results/                   Corrected v1.1 aggregate benchmark
results_phishstorm/        Phase 2 aggregate external results
results_phase3/            Phase 3A aggregate comparisons and original manifest
results_phase3b/           Phase 3B frozen evaluation aggregates
results_phase3b_audit/     Pre-inference cohort audit
data/                      Empty for local official datasets
~~~

## Research workflow

1. Benchmark lexical classifiers on PhiUSIIL using random and domain-grouped splits ([protocol](docs/PROTOCOL.md)).
2. Evaluate the frozen original model on PhishStorm ([protocol](docs/PROTOCOL_PHISHSTORM.md)).
3. Compare four URL representations in grouped CV and exploratory PhishStorm validation ([protocol](docs/PROTOCOL_PHASE3.md)).
4. Audit URL-Phish v2 and evaluate the four frozen models without retraining or threshold tuning ([protocol](docs/PROTOCOL_PHASE3B.md)).
5. Inspect recorded aggregate results and, with the exact local artifacts, individual experimental scores.

The earlier ISCX-URL2016 pathway remains in the source as unused tooling; no ISCX result is reported. See [reproduction notes](docs/REPRODUCIBILITY.md) before running new experiments. Preserve the original artifacts; new runs may not have identical serialized byte hashes.

## Data and attribution

- PhiUSIIL Phishing URL (Website), UCI Machine Learning Repository, [dataset 967](https://archive.ics.uci.edu/dataset/967); related paper: [Prasad & Chandra, 2024](https://doi.org/10.1016/j.cose.2023.103545).
- PhishStorm: [research dataset](https://doi.org/10.24342/f49465b2-c68a-4182-9171-075f0ed797d5).
- URL-Phish v2: [Mendeley Data](https://doi.org/10.17632/65z9twcx3r.2).

Consult the original sources and their usage terms. Download raw datasets only from their authorized repositories. Do not follow listed URLs or share raw URL lists, credentials, or untrusted serialized models.

## Research status and contribution

The recorded experiments were executed by Emre Uner on his Windows research computer in December 2026. Claude and ChatGPT assisted with code, protocol drafts, tests, analysis and documentation; see [research log](docs/RESEARCH_LOG.md). The author ran the commands, collected the actual outputs and verified the local console's four-model inference. Results are independently inspectable as aggregate artifacts, but original timing/serialized model files are not recreated by this archive. The research manuscript is not included and no peer-reviewed publication is claimed. Code reuse licensing has not been selected for this archive.
