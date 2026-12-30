# Research update — December 29, 2026

Emre Uner | PhishGuard AI, exploratory Phases 5–6

## Phase 5: multi-source generalization

Use the same matched held-out test cohort per target for all six fits: PhiUSIIL 212,515; PhishStorm 78,125; URL-Phish 93,727. Remove cross-training canonical/loose duplicates from both source candidates and exclude target overlap with both candidates. Compare 18 Random Forest fits, using balanced nominal source/class weights and fixed threshold 0.5.

| Metric | Pooled training improves relative to single-source baseline |
|---|---:|
| F1 | 10 / 12 |
| ROC-AUC | 9 / 12 |
| Average precision | 10 / 12 |
| False-positive rate (lower) | 7 / 12 |
| Recall | 5 / 12 |
| Balanced accuracy | 6 / 12 |

On URL-Phish, normalized-full pooling reduces FPR from 26.85% to 13.02% compared with PhiUSIIL-only training (22,751 to 11,034 false alarms). However, recall falls from 89.72% to 72.18%, and ROC-AUC from .8759 to .8545. Host-lexical pooling increases FPR versus PhiUSIIL-only training on the same cohort. Source diversity, sample size, and source/class weighting are not independently identified. See results_phase5/metrics.csv and contrasts.csv for all contrasts.

## Phase 6: source-only decision thresholds

Hold out the same three target corpora. Split the pooled training sources by randomly selected domain groups into fit and calibration; keep both disjoint from the target. Fit six models and compare fixed 0.5, pooled nominal 5% FPR cap, and worst-source nominal 5% FPR cap. Select thresholds only from legitimate calibration scores. Freeze each decision policy before its target inference. This does not calibrate probability estimates.

| Target | Representation | Fixed FPR | Strict FPR | Fixed recall | Strict recall |
|---|---|---:|---:|---:|---:|
| PhiUSIIL | Normalized full | 2.73% | 1.18% | 52.48% | 43.43% |
| PhiUSIIL | Host lexical | 17.13% | 3.70% | 58.13% | 42.85% |
| PhishStorm | Normalized full | 54.47% | 36.75% | 85.24% | 73.81% |
| PhishStorm | Host lexical | 24.31% | 18.26% | 38.74% | 30.58% |
| URL-Phish | Normalized full | 12.88% | 4.25% | 71.18% | 56.98% |
| URL-Phish | Host lexical | 24.15% | 5.03% | 74.71% | 55.26% |

The strict policy meets the calibration cap for both sources in all six fits (12/12 source evaluations), but the target FPR cap is attained in 3/6 external comparisons, compared with 1/6 on fixed 0.5 and 2/6 on pooled cap. False alarms and recall both fall under the strict policy across all six paired comparisons. URL-Phish normalized full: false alarms fall from 10,911 to 3,605 while missed phishing increases from 2,594 to 3,872. ROC-AUC and AP are unchanged across policies applied to the same scores. Largest-domain share in one phishing calibration partition is 38.18%. These are descriptive outcomes on previously inspected sources.

## Verification and limits

The source code and protocol hashes match the evaluation manifests. The supplied original CSV outputs and individual threshold JSON files match the recorded SHA-256 hashes; both review figures were recreated from the verified metrics, not asserted to be original PNG bytes. Separate pre-fit audit JSONs were not supplied for public packaging, and per-record scores were not available to recompute ranking metrics. The prior PhishGuard research console remains a Phase 3 prototype. No raw URLs, model binaries, or manuscript are distributed.

**47 software tests** pass in the development environment through Phase 6; 31 passed in the author’s Phase 4 Windows run. Testing checks software behavior rather than establishing detection efficacy. Claude and ChatGPT assisted with the implementation and manuscript; local experiments were executed by the author. Future work: a fourth, previously unevaluated corpus, with a fixed protocol and candidate models before scoring (Phase 7, not yet run).
