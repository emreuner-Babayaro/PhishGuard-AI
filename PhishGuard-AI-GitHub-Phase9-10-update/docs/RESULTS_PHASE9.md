# Phase 9 — Retrospective chronological validation
**Completed 2026-12-30; research update, not peer review.**

The pinned PhreshPhish v1.0.1 projection contained 666,315 records. The initial pre-inference audit failed because March–April 2025 calibration had no legitimate records. The original audit is retained, not erased. The amendment moved development to July–September 2024 fit and October 2024 calibration, excluded November 2024–April 2025 (64,259 positive-only records) from fit/calibration/test, and preserved the original future test membership hashes. The gap remains an exclusion reference. No predictions or training preceded the revision.

| Cohort | Rows | Legitimate | Phishing | Domains |
|---|---:|---:|---:|---:|
| Fit | 250,892 | 157,908 | 92,984 | 103,071 |
| Calibration | 20,541 | 4,769 | 15,772 | 15,179 |
| Early test | 55,357 | 27,156 | 28,201 | 41,577 |
| Late test | 95,047 | 35,365 | 59,682 | 67,907 |

Two random forests and both policies per representation were frozen before scoring. The empirical benign calibration FPR was 4.97% (normalized-full) and 4.99% (host-lexical).
 
| Representation / policy | Early FPR | Early recall | Late FPR | Late recall |
|---|---:|---:|---:|---:|
| Normalized full / fixed .5 | 8.03% | 56.42% | 8.51% | 56.25% |
| Normalized full / calibrated | 5.38% | 51.79% | 5.73% | 52.62% |
| Host lexical / fixed .5 | 7.78% | 49.88% | 7.68% | 54.10% |
| Host lexical / calibrated (primary) | 5.48% | 46.33% | 5.39% | 47.18% |

The primary calibrated threshold is 0.6141367461205752. FPR exceeds the 5% target in both tests; 95% conditional cluster intervals are 5.18–5.78% and 5.12–5.67%. Recall intervals are 42.04–50.89% and 45.75–48.69%. Late-minus-early paired FPR is −0.09 percentage points (95% interval −0.46 to +0.28); recall +0.85 points (−3.78 to +5.31). No evidence of a definite temporal difference, and no equivalence claim. More than half of phishing records are missed in both windows. Each 2,000-draw bootstrap uses the union of observed domains (106,348, including 3,136 shared). The estimates reflect retrospective cohorts and fixed fits, not prospective traffic or guarantees. This is not the corpus provider's official benchmark.

## Evidence and reproduction boundaries

All 20 manifest-listed output hashes across the failed audit, revised audit and final run match supplied files, including the original final plot. Twelve confusion matrices and count-derived metrics, 40 bootstrap point estimates, 20 paired differences and 16 URL-weighted domain summary points reconcile. The raw metadata, individual predictions, model binaries, and resampling arrays were not supplied for independent rerun; rank metrics, equal-domain metrics and interval endpoints are recorded, not independently recomputed. The author's Windows suite reported 101 passing tests; software tests are not model-validation results. AI-assisted drafting and coding is documented in the research log.

The original Phase 8 manifest records the original comparison.png hash. Phase 9.0 was executed with that PNG present; the earlier public release has only the derived comparison_review.png. An exact replay of Phase 9.1/9.2 must possess the original Phase 8 PNG (SHA-256 5e0c98f7b6ebd9b38d3169cb7e2fbb14458cdf4aa32c27934218c7107d882632), plus pinned source metadata and versions. Do not rename the derived plot or bypass any integrity gate. The public aggregate report remains inspectable without these private items.

Source: [PhreshPhish v1.0.1 dataset card, pinned revision](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239), [Dalton et al. (2026)](https://arxiv.org/abs/2507.10854v2). Only aggregate artifacts are included here; no raw URL metadata, HTML, trained binaries, or unpublished manuscript.
