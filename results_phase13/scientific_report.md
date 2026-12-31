# PhishGuard AI — Phase 13 Scientific Synthesis

## Scope and outcome

Aggregate integrity review of the frozen Phase 12B external comparison. No model was trained or scored in this phase.

**Prespecified constrained-improvement criterion: not met.**

External test: 17,393 URLs (13,466 benign; 3,927 phishing) across 17,076 domains. Both models were fitted on the previously audited July–September 2024 fit cohort and used thresholds frozen from October 2024 calibration only.

## External performance at the frozen thresholds

| Metric | Random Forest | Hybrid Logistic Regression |
|---|---:|---:|
| Recall | 62.54% | 80.39% |
| False-positive rate | 6.28% | 23.45% |
| Precision | 74.38% | 49.99% |
| Accuracy | 86.68% | 77.42% |
| F1 | 67.95% | 61.65% |
| Balanced accuracy | 78.13% | 78.47% |
| ROC-AUC | 83.80% | 87.35% |
| Average precision | 75.66% | 78.73% |
| Equal-domain recall | 64.33% | 81.55% |
| True positives | 2,456 | 3,157 |
| False positives | 846 | 3,158 |
| False negatives | 1,471 | 770 |
| True negatives | 12,620 | 10,308 |

## Paired domain-cluster bootstrap (5,000 valid draws)

URL recall increased by 17.85 percentage points (95% interval: 16.35–19.40 percentage points). URL FPR increased by 17.17 percentage points (95% interval: 16.37–17.94 percentage points). The net cohort trade-off was 701 additional true positives and 2,312 additional false positives.

## Prespecified success checks

- adequate bootstrap: PASS
- both observed fpr at most 0 05: FAIL
- candidate fpr upper 95 at most 0 05: FAIL
- url recall gain at least 0 02: PASS
- url recall gain lower 95 above zero: PASS
- no observed equal domain recall loss: PASS

## Interpretation

- Hybrid LR yielded higher URL and equal-domain phishing recall and higher ROC-AUC.
- Both observed false-positive rates exceeded the prespecified 5% target; hybrid also failed the upper-interval requirement.
- The paired recall gain interval excluded zero, but the joint constrained-improvement criterion was not met.
- Higher AUC does not establish improved operating performance at the frozen thresholds.

## Limitations

- Conditional domain-cluster intervals reflect only this selected cohort and fitted models, not retraining variation or future populations.
- Source collection structure differs by class, including a 42.91 percentage-point path-share contrast; hostname-only models may still reflect source bias.
- Previously encountered domains and URL keys were excluded, but content, feed and campaign overlap may remain.
- External dataset release date does not establish independent chronological validation.
- Aggregate integrity checks cannot independently reconstruct raw scores, AUC, bootstrap draws, or model fitting; no raw data or model binaries were loaded.
- No deployment guarantee, no external threshold tuning, and no claim of independent peer review.

The frozen result is retained unchanged. Any new training or threshold selection would require a separately specified study and an untouched test cohort.
