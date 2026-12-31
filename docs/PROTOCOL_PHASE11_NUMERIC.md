# Phase 11D — Calibration-only numerical reproducibility diagnostic

Drafted 2026-12-30 after two failed Phase 11 v1.1 real runs. This is a
post-failure exploratory diagnostic, not a completed Phase 11 experiment.
The first run matched 20 calibration rows, then failed the exact true-negative
count replay on target metrics. The second failed average-precision replay
during calibration. Preserve both failed partial directories and the unchanged
Phase 11 v1.1 code, hashes, protocol, original Phase 10 and Phase 9 results.

The supplied first freeze showed two calibrated thresholds differing from
the original by exactly one representable floating-point step (about
1.11e-16); the second had identical thresholds. This establishes small
numerical differences, not the cause of either replay failure.
Hypothesis: parallel forest probability aggregation can vary summation order,
which could change ties, decisions at an exact threshold, and ranking metrics.

Verify Phase 11 v1.1 pins, original Phase 9.2/10 manifests and hashes, both
failed freeze records, and all original cohort/provenance/source/version
checks. Build the same fit and calibration matrices only. Use the same ten
fixed seeds, model settings, class weights and fit data. Fit each forest once
with the original n_jobs=-1; then on the same fitted forest perform exactly
four predictions of the original calibration cohort in fixed order:
parallel_1, parallel_2 (n_jobs=-1), serial_1, serial_2 (n_jobs=1).
No changes to learned model parameters or fit algorithm; restore n_jobs
after each forest. No aggregation of forest predictions across seeds.

For each seed, compare parallel_1 vs parallel_2, serial_1 vs serial_2,
parallel_1 vs serial_1. Report aggregate counts of scores that differ
exactly, maximum absolute difference, and aggregate numbers of binary
decisions that differ at each original threshold. For all four modes,
compare aggregate calibration confusion counts, ROC-AUC and average
precision to the original Phase 10 calibration records; report deltas and
whether the original numerical tolerances are met. Separately record newly
computed source-only calibration threshold differences for diagnostic
purposes only; all measurement decisions use the original recorded
thresholds. Run all ten seeds, do not choose a mode or threshold based on
the result. No test-cohort feature extraction or scoring; historical test
memberships are reconstructed solely to verify the original audit.

Save only aggregate diagnostic CSV/JSON and manifest, no URL examples,
domain identities, row-level scores, model binaries or per-record
predictions. No embedded URLs visited, resolved or fetched. Retain original
Phase 11 failure records. The original Phase 11 strict replay remains
blocked, even if some diagnostic modes match. A serial result that is
repeatable here does not prove a unique numerical implementation or
explain the exact prior mismatch, because the old predictions and forests
were not saved. Any later deterministic inference procedure and
reevaluation must be separately specified and reported, with a fresh cohort
for claims about independent generalization. No thresholds or tolerances
are loosened and no test results are created by this diagnostic.
