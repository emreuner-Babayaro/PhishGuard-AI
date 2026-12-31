# Phase 9.2 — frozen chronological evaluation
December 30, 2026. Implementation note before first Phase 9 fit or inference.
The Phase 9.0 audit failed and Phase 9.1 amended the calendar windows before
any model scores. Preserve both audit directories and follow their protocols.
The reviewed successful 9.1 audit has SHA-256
a95af5d69a7d6beb1b0810a064f319f7019c6ae4e2a61fa7a49d206d14001136.
Fit 250,892 rows; calibration 20,541 rows (4,769 benign); early test 55,357;
late test 95,047. Gap 64,259 phishing records, exclusion reference only.
The test groups' exact ordered identities were preserved from the first audit.
No new validation dataset or model selection is introduced here.

## Evaluation
Recompute and match the audited cohorts, audit hashes and pinned model code.
Two random forests (100 trees, leaf minimum 2, seed 42), separate normalized_full
and host_lexical representations with the existing class-balanced single-source
fit weights. No hyperparameter/feature tuning. Threshold is either fixed .5
or chosen from benign October 2024 calibration scores by the existing empirical
5% cap (score >= threshold, ties excluded at the boundary). Both fits and all
thresholds recorded before either future test is scored. No model binaries
or scores for individual records retained. Models are trained and held in memory;
the freeze JSON documents the fit/cohort/schema/thresholds, not model bytes.

Primary: host_lexical at calibrated_cap, late minus early URL-weighted FPR and
recall, and whether each observed FPR is <= 0.05. Secondary fixed .5,
normalized_full, confusion counts, precision, F1, balanced accuracy, accuracy,
ROC-AUC and average precision; equal-domain FPR and recall separately.
No outcome-dependent threshold or date adjustments.

## Uncertainty
2,000 joint domain-cluster bootstrap draws, seed 90742, sampling the union of
early/late test domain groups with replacement. A shared domain's counts in
both periods receive the same draw multiplicity (also shared across all
configurations). Exclude draws missing either class in either period and report
discarded draws; percentile 2.5/97.5% intervals for count-based FPR, recall,
precision, F1 and balanced accuracy, and paired late minus early differences.
Zero predicted positives yields precision 0, consistent with the previous
pipeline. Rank metrics and equal-domain metrics are descriptive points only.
Intervals condition on the fitted models and observed test-domain population;
they do not incorporate model-fitting uncertainty or capture dependence across
different domains/campaigns. No multiple-testing-adjusted hypothesis claims.

## Scope
Retrospective single-corpus study, not the official PhreshPhish benchmark,
not prospective drift estimation and not a deployment or cross-feed guarantee.
The gap and source sampling choices, temporal class balance, repeated future
domains and selection by pre-May overlap exclusion affect interpretation.
No embedded URLs are visited, resolved, rendered or exported. Store only
aggregates and reviewed hashes; keep the projected metadata private.
Preserve any failed/partial output, never overwrite it.
