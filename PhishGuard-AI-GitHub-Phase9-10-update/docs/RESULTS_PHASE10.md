# Phase 10 — Fixed-seed sensitivity
Completed 2026-12-30. Retrospective analysis conditional on previously scored Phase 9 cohorts; no independent new test.

Ten host-lexical forests differ only in predetermined random_state (42, 7, 19, 73, 101, 137, 211, 307, 401, 509). Each uses the exact Phase 9 fit/calibration partitions, same feature schema, hyperparameters and class weights, and a source-only empirical threshold against the 5% benign calibration target. All ten fit/calibration thresholds were frozen before either test window was scored. Seed 42 reproduced the original six Phase 9 hostname aggregate records within the specified tolerances.

| Period / policy | Mean FPR (SD), % | Observed FPR range, % | Mean recall (SD), % | Observed recall range, % | Seeds meeting 5% test FPR |
|---|---:|---:|---:|---:|---:|
| Early / fixed .5 | 7.76 (0.06) | 7.67–7.85 | 49.92 (0.09) | 49.76–50.04 | 0/10 |
| Early / calibrated | 5.52 (0.10) | 5.38–5.73 | 46.34 (0.23) | 45.72–46.59 | 0/10 |
| Late / fixed .5 | 7.69 (0.05) | 7.58–7.76 | 54.49 (0.23) | 54.10–54.83 | 0/10 |
| Late / calibrated | 5.44 (0.10) | 5.30–5.64 | 47.46 (0.43) | 46.94–48.39 | 0/10 |

SD is the sample standard deviation across the ten fixed seeds, in percentage points. Ranges are observed minima/maxima, not confidence intervals. All ten calibrated models met the empirical calibration cap (236–238/4,769 benign false alarms), yet none met it on either future test. The observed cap failure and low recall are not exclusive to seed 42 in this design.

The primary paired late-minus-early FPR averages −0.076 percentage points (SD 0.040), recall +1.115 points (SD 0.596); every observed FPR difference is negative and recall difference positive. These are descriptive paired seed differences, not independent test periods or a population-level statistical inference. Do not pool these seed ranges with Phase 9 domain-cluster intervals.

## Aggregate decision agreement
| Primary policy | Actual class | Rows | All not flagged | All flagged | Mixed |
|---|---|---:|---:|---:|---:|
| Early | Legitimate | 27,156 | 25,445 | 1,290 | 421 (1.55%) |
| Early | Phishing | 28,201 | 14,669 | 12,368 | 1,164 (4.13%) |
| Late | Legitimate | 35,365 | 33,121 | 1,641 | 603 (1.71%) |
| Late | Phishing | 59,682 | 29,553 | 26,555 | 3,574 (5.99%) |

Mixed means one to nine of the ten models flagged the URL. Similar aggregate metrics do not guarantee identical decisions. The study does not define an ensemble, abstention policy, deployment threshold or operational guarantee.

## Verification and caveats
All 112 software tests passed in the author's Windows run. There were 10 new fits (seed-42 reconstruction plus nine other seeds), 20 calibration rows and 40 test-policy-period rows; the same 150,404 test records were used repeatedly. The run hit a PermissionError during final directory rename, but all aggregate outputs and manifest were already saved. The author verified 9/9 SHA-256 output hashes and renamed the partial folder successfully without repeating the experiment.

The supplied archive was independently checked: all nine file hashes, prior references, code/protocol, freeze record, 60 confusion matrices and count-derived rates, six seed-42 aggregate rows, 28 seed-summary rows, 14 paired summaries, four cap counts, eight agreement totals/bounds and primary JSON reconcile. Individual score vectors, raw metadata, model files and per-record vote counts were not supplied. Ranking metrics, threshold selection from raw benign scores, and per-record agreement cannot be independently recalculated from aggregate records. No independent raw-data rerun or peer review is claimed. No model binary, raw URLs or private paper is included.

Phase 10 final manifest SHA-256: 60d1f2054e5250d38adcb10f15c5f422b5f093998d979c922058ded1434e3a91.
