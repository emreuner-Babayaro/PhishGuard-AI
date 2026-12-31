# Phase 11.2 — Retrospective serial-inference error burden

Version 1.0, drafted 2026-12-30 after two failed Phase 11 v1.1 exact replay
attempts and the calibration-only Phase 11D diagnostic, before this new run.
The original Phase 11 v1.1 result remains incomplete. This is a new protocol,
not a tolerance relaxation, and the Phase 9/10 test outcomes were already
known. It is not independent validation or prospective preregistration.

The reviewed Phase 11D manifest SHA-256 is
a7f2a842dd2d9ce26548fa4130b2e8d8a0fd710f12b1d075b5af19249df792f6.
The diagnostic found differences in probability values on all ten same-fitted
forests between parallel predictions, and no differences between the two
serial predictions on any of those forests. At the original calibrated
threshold, serial inference matched 19/20 calibration confusion-count rows
across both policies, and 20/20 ranking metric rows within the original
tolerances. This supports choosing a fixed serial prediction method on the
development cohort alone; it does not prove generic reproducibility or
explain every individual failed replay. Keep Phase 11 v1.1 partial results
and Phase 11D outputs unchanged.

Use the identical source release and audited July–September fit,
October calibration, and original early/late chronological test memberships.
Verify the exact prior Phase 9.2, Phase 10 and 11D manifests and output hashes,
all previous source/protocol/pin hashes and the reviewed Phase 9 audit gates.
Record the separately pinned Phase 11.2 source and protocol hashes before
fitting and verify them before test inference and output finalization.

Fit the same ten predetermined Random Forest seeds, same class-balanced
weights, n_estimators=100, min_samples_leaf=2, n_jobs=-1 during fitting.
Set n_jobs=1 on each fitted object for all probability inference. Check two
serial predictions of each calibration matrix are exactly equal on the same
fitted object (no tolerance). Compute exactly one new calibrated threshold
per seed from those original benign calibration scores using the unchanged
Phase 6 threshold_for_cap rule, require empirical calibration FPR <=0.05.
Secondary policy stays fixed 0.5. Store all ten serial thresholds and source
hashes before any test prediction. Do not choose seeds, features, policies,
or thresholds based on test outcomes. Do not attempt to recreate the old
parallel thresholds; report differences descriptively.

For each frozen model and each original test window, repeat serial prediction
twice and require exact equality on the same fitted model. Stop if any repeat
differs; no retries, precision rounding, tolerance loosening or target-derived
modifications. This checks same-fitted-object repeatability conditional on
this environment, not reproducibility across independent fits or hardware.
No independent new test data; never claim generalization to a new population.

Primary: the Phase 11 v1.1 error-burden estimands, unchanged, for calibrated
serial policy in each class and period. Secondary: fixed 0.5. Compute URL-
weighted and equal-class-domain error rates for each seed and descriptive
means over the ten; persistent misclassification across every seed, mixed
and always-correct counts, any/all persistent-error class-domain counts,
anonymous top 1% persistent-error volume, count of single-row class-domains
and largest 1% URL row share. Definitions and limitations as in v1.1. Do not
export per-domain or per-row data, prediction scores, or models. Report
descriptive new-minus-old Phase 10 metric differences across all 20
calibration and 40 test aggregate records, no claim of exact replay.

Record 30 same-fitted-object repeat checks (10 calibration and 20 test).
Save only aggregate outputs, freeze and manifest; no embedded URL visited,
resolved or fetched. Preserve all previous records. Error persistence is
correlated across seeds; domain weighting changes the estimand; top-1% shares
describe different ranked groups; no confidence intervals or significance
tests here, no causal or operational guarantee. Any model improvement based
on these known test cohorts requires a genuinely untouched future cohort.
