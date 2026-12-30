# PhishGuard AI

**Cross-dataset reliability of lexical phishing URL detection — Research update through Phase 10**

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

## December 29 research update: Phases 5 and 6

**Phase 5:** 18 random forest fits, each evaluated on a matched target cohort excluded from both training candidates under the recorded overlap definitions. Pooling improves F1 in 10/12 paired contrasts, ROC-AUC in 9/12, FPR in 7/12 and recall in 5/12. Results do not support uniformly superior multi-source training.

![Phase 5 matched-cohort results, recreated from the verified CSV](results_phase5/comparison_review.png)

**Phase 6:** six new fits and 18 paired decision policy evaluations. The strict per-source nominal 5% calibration FPR cap succeeds on all 12 source-specific calibration evaluations but only 3/6 target model/cohort evaluations. All six strict comparisons decrease false alarms and recall relative to fixed 0.5.

![Phase 6 paired threshold results, recreated from the verified CSV](results_phase6/comparison_review.png)

The Phase 5 and 6 experiments are exploratory because all three corpora had already been examined. No deployment, probability-calibration, or independent prospective validation claim is made. See [the dated research note](docs/RESULTS_PHASE5_6.md) for interpretation and artifact boundaries. The existing v3.0 console intentionally displays the original Phase 3 results; Phase 5–7 aggregates are available as repository files and have not been integrated into the live URL scoring UI.

## December 30 research update: Phase 7 — fourth-corpus evaluation

Two random forests were fit using the three earlier corpora (344,319 fit and 90,612 calibration records). A prespecified policy was tested on 62,111 Wangchuk records (39,217 legitimate, 22,894 phishing), excluded from the union of all earlier cleaned sources by domain, canonical and loose URL keys.

| Host-lexical policy | Recall | FPR | F1 | ROC-AUC |
|---|---:|---:|---:|---:|
| Fixed 0.5 | 72.12% | 39.66% | 0.6009 | 0.7159 |
| Pooled 5% source cap | 63.04% | 28.24% | 0.5964 | 0.7159 |
| Prespecified worst-source cap | 60.42% | 26.37% | 0.5877 | 0.7159 |

The primary policy meets the empirical calibration constraints (pooled FPR 2.97%) but fails the external 5% FPR target. It produces 10,343 false positives and 9,062 false negatives; versus fixed 0.5, there are 5,210 fewer false alarms and 2,679 additional misses. All six target configurations miss the cap. The primary configuration remains the one prespecified before target inference, not the highest-F1 configuration.

![Original Phase 7 comparison chart](results_phase7/comparison.png)

[Phase 7 results and limitations](docs/RESULTS_PHASE7.md) | [Original pre-run protocol](docs/PROTOCOL_PHASE7.md) | [Primary result JSON](results_phase7/primary_result.json) | [All metrics](results_phase7/metrics.csv)

This is a newly evaluated retrospective corpus, not verified independent temporal or feed validation. Wangchuk label meaning was inferred from publisher counts, and both Wangchuk and URL-Phish report PhishTank sourcing. The dashboard remains the original Phase 3 research console. Phase 8 reuses this fourth-corpus cohort for retrospective uncertainty and error analysis.

## December 30 research update — Phase 8: conditional domain-cluster uncertainty

The author reconstructed both Phase 7 source-only random forests and checked all 24 calibration and six target policy records. The run manifest reports matching original/recreated model digests and exact confusion counts; ranking metrics agree within the fixed absolute tolerance. The same 62,111 URLs in 19,181 overlap-excluded Wangchuk domain groups and original thresholds were used. All 2,000 paired domain-cluster bootstrap draws were valid (no independent new corpus). 

| Primary hostname per-source cap | Estimate | Conditional 95% interval |
|---|---:|---:|
| FPR | 26.37% | 21.07%–32.00% |
| Recall | 60.42% | 58.77%–62.00% |
| F1 | 0.5877 | 0.5577–0.6190 |
| Precision | 57.22% | 52.02%–63.19% |
| Balanced accuracy | 67.02% | 64.14%–69.74% |

The paired FPR difference from the fixed .5 hostname baseline is −13.29 percentage points (95% interval −18.05 to −9.10); recall difference is −11.70 points (−13.36 to −10.61). F1 and balanced-accuracy difference intervals include zero. All six configurations have lower FPR interval bounds above 5%. Equal-domain primary legitimate FPR is 65.06%, versus 26.37% URL-weighted. The highest-error 10% of legitimate-containing groups account for 81.57% of primary false positives. Hypothetical prevalence scenarios estimate error burden with fixed class-conditional rates, not actual field forecasts.

![Phase 8 comparison recreated from verified interval CSV](results_phase8/comparison_review.png)

[Phase 8 findings and limitations](docs/RESULTS_PHASE8.md) | [Original protocol](docs/PROTOCOL_PHASE8.md) | [Interval CSV](results_phase8/bootstrap_intervals.csv) | [Paired contrasts](results_phase8/paired_contrasts.csv)

The original six CSV/JSON output hashes match; the original PNG was transferred as WebP, so the included graph is a derived visualization, not the hash-matched original. No original raw data, row predictions, cluster-count matrix, or model files were supplied to the package reviewer. The intervals are conditional on the fixed observed corpus and reconstructed models, not population/deployment guarantees.

## December 30 research update — Phase 9: temporal validation

The fifth corpus, PhreshPhish v1.0.1, contributes 250,892 fit, 20,541 calibration, 55,357 early test and 95,047 late test records. The original calibration window lacked legitimate records; an amendment before fitting or scoring retained both exact test cohorts. Both models and their thresholds were frozen before evaluation.

| Primary host-lexical calibrated policy | Early future test | Late future test |
|---|---:|---:|
| FPR | 5.48% | 5.39% |
| Recall | 46.33% | 47.18% |

Neither future FPR meets the 5% empirical calibration target. The paired domain-cluster intervals for late-minus-early FPR and recall include zero; neither equivalence nor operational safety is established. More than half the phishing records are missed in each period.

![Phase 9 frozen chronological test comparison (original hash-verified plot)](results_phase9_2/comparison.png)

[Phase 9 findings and limitations](docs/RESULTS_PHASE9.md) | [Original protocol](docs/PROTOCOL_PHASE9.md) | [Pre-inference amendment](docs/PROTOCOL_PHASE9_1.md) | [Evaluation protocol](docs/PROTOCOL_PHASE9_2.md) | [Metrics](results_phase9_2/metrics.csv).

Both audits and final aggregate outputs are preserved. Exact replay requires the original Phase 8 plot, which was not included in the earlier public release; see reproduction notes. No raw URLs or unpublished manuscript are included.

## December 30 research update — Phase 10: fixed-seed sensitivity

Ten predetermined seeds, identical reviewed Phase 9 chronological cohorts, and the same hostname lexical representation. Every source-calibrated model meets the empirical 5% calibration cap, but **none meets 5% on either previously scored test period**.

| Calibrated hostname policy | Early test | Late test |
|---|---:|---:|
| Mean FPR | 5.52% | 5.44% |
| FPR range across seeds | 5.38–5.73% | 5.30–5.64% |
| Mean recall | 46.34% | 47.46% |
| Seeds meeting 5% test FPR | 0/10 | 0/10 |

![Phase 10 descriptive seed distributions (original hash-verified plot)](results_phase10/comparison.png)

Seed 42 reproduces the prior aggregate outcomes. The distributions are conditional on fixed, previously scored cohorts; ranges and SDs are not confidence intervals or independent validation. Class-specific decision agreement shows that aggregate stability does not imply identical predictions.

[Phase 10 results and limitations](docs/RESULTS_PHASE10.md) | [Protocol](docs/PROTOCOL_PHASE10.md) | [Seed metrics](results_phase10/seed_metrics.csv) | [Raw-free agreement totals](results_phase10/decision_agreement.csv).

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

Open http://127.0.0.1:8502. Tests use synthetic fixtures; 31 tests passed on the Phase 4 Windows installation; 112 tests passed in the author’s Windows environment through Phase 10. No AI-service API key is required.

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
results_phase5/            Matched multi-source training aggregate results
results_phase6/            Source-only threshold calibration aggregate results
results_phase7_audit/      Fourth-corpus pre-inference audit
results_phase7/            Fourth-corpus frozen-policy aggregate results
results_phase8/            Conditional cluster resampling and error burden aggregates
results_phase9_audit/      Original failed chronological coverage audit
results_phase9_1_audit/    Revised audit; exact future test memberships preserved
results_phase9_2/          Frozen chronological evaluation and cluster intervals
results_phase10/           Fixed-seed aggregate sensitivity and agreement
data/                      Empty for local official datasets
~~~

## Research workflow

1. Benchmark lexical classifiers on PhiUSIIL using random and domain-grouped splits ([protocol](docs/PROTOCOL.md)).
2. Evaluate the frozen original model on PhishStorm ([protocol](docs/PROTOCOL_PHISHSTORM.md)).
3. Compare four URL representations in grouped CV and exploratory PhishStorm validation ([protocol](docs/PROTOCOL_PHASE3.md)).
4. Audit URL-Phish v2 and evaluate the four frozen models without retraining or threshold tuning ([protocol](docs/PROTOCOL_PHASE3B.md)).
5. Inspect the recorded Phase 3 aggregates and, with the exact local artifacts, individual experimental scores (Phase 4 console).
6. Compare single-source and pooled training on matched corpus-wise held-out cohorts ([Phase 5 protocol](docs/PROTOCOL_PHASE5.md)).
7. Compare three threshold policies using source-only grouped calibration ([Phase 6 protocol](docs/PROTOCOL_PHASE6.md)).
8. Evaluate a fourth corpus using prespecified source-only models and thresholds ([Phase 7 protocol](docs/PROTOCOL_PHASE7.md)).
9. Reconstruct the two Phase 7 source-only fits, verify all six threshold outcomes and report conditional domain-cluster uncertainty ([Phase 8 protocol](docs/PROTOCOL_PHASE8.md)).

10. Audit time windows and perform fixed temporal evaluation ([Phase 9 protocol](docs/PROTOCOL_PHASE9.md), [amendment](docs/PROTOCOL_PHASE9_1.md)).

11. Reproduce seed 42 and compare ten predetermined random seeds on the original chronological cohorts ([Phase 10 protocol](docs/PROTOCOL_PHASE10.md)).

The earlier ISCX-URL2016 pathway remains in the source as unused tooling; no ISCX result is reported. See [reproduction notes](docs/REPRODUCIBILITY.md) before running new experiments. Preserve the original artifacts; new runs may not have identical serialized byte hashes.

## Data and attribution

- PhiUSIIL Phishing URL (Website), UCI Machine Learning Repository, [dataset 967](https://archive.ics.uci.edu/dataset/967); related paper: [Prasad & Chandra, 2024](https://doi.org/10.1016/j.cose.2023.103545).
- PhishStorm: [research dataset](https://doi.org/10.24342/f49465b2-c68a-4182-9171-075f0ed797d5).
- URL-Phish v2: [Mendeley Data](https://doi.org/10.17632/65z9twcx3r.2).
- Wangchuk (2026), Phishing URL dataset v1: [Mendeley Data](https://doi.org/10.17632/3jddhy2f6s.1). CC BY 4.0; target labels inferred from publisher class totals.

- PhreshPhish v1.0.1: [dataset card](https://huggingface.co/datasets/phreshphish/phreshphish), [Dalton et al. (2026)](https://arxiv.org/abs/2507.10854v2).

Consult the original sources and their usage terms. Download raw datasets only from their authorized repositories. Do not follow listed URLs or share raw URL lists, credentials, or untrusted serialized models.

## Research status and contribution

The recorded experiments were executed by Emre Uner on his Windows research computer in December 2026. Claude and ChatGPT assisted with code, protocol drafts, tests, analysis and documentation; see [research log](docs/RESEARCH_LOG.md). The author ran the commands, collected the actual outputs and verified the local console's four-model inference. Results are independently inspectable as aggregate artifacts, but original timing/serialized model files are not recreated by this archive. The current consolidated APA 7 manuscript is maintained privately and not included; no peer-reviewed publication is claimed. The repository includes aggregate Phase 5–10 results and the pre-run protocol files, not the unpublished manuscript. Code reuse licensing has not been selected for this archive.
