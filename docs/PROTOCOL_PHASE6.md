# Phase 6 — Source-only threshold calibration (exploratory)

Draft 2026-12-29 after reviewing Phase 5, before Phase 6 results. All three
datasets have already been inspected. This is exploratory, not prospective
confirmation. Original Phase 1–5 results are preserved.

## Question

Can a decision threshold estimated solely from training-source calibration
data produce a lower external false-positive rate while retaining useful
phishing recall? Compare a fixed threshold of 0.5 with two source-only
threshold policies. The nominal 5% calibration FPR target is an illustrative
research constraint, not an operational requirement or safety guarantee.
No probability calibration is performed; scores remain uncalibrated.

## Cohorts

Verify the exact reviewed Phase 5 manifest and re-create its audited
three source partitions and common external test cohorts. Use the pooled
training pair for each target, with prior canonical/loose duplicate
exclusions. Within the pooled pair, use one GroupShuffleSplit by registrable
domain (20% of groups, seed 42), shared across representations. Remove
calibration rows with any residual domain/canonical/loose overlap with fit.
Require at least 100 rows and 100 domains for each class within each fit and
calibration source and each external test cohort. Audit before fitting;
recompute the saved audit before evaluation. Stop on any discrepancy.

## Fitting and fixed policies

Six new RF fits (two previous representations x three target corpora).
100 trees, min_samples_leaf=2, seed=42. Apply Phase 5 equal nominal
source/class weights on the fit partition only. The target corpus is
not used for fitting or threshold estimation. Use the same fitted model
and exact target cohort for all three policies:

1. Fixed threshold 0.5.
2. Pooled cap: smallest representable threshold just above the first
   excess benign score in unweighted pooled calibration data such that
   empirical FPR <= 5%.
3. Worst-source cap: maximum of the two individual source thresholds
   by the same rule; each calibration source satisfies its own 5% cap.

A URL is flagged if score >= threshold. Equal scores are not arbitrarily
split. A threshold just above 1 can flag nothing. Record the thresholds
and individual source caps to a file before that fit's target inference.
No feedback, re-selection, new representation, or threshold tuning from
external metrics. Do not claim that a 5% calibration cap ensures a 5%
external FPR.

## Reporting

Report all 18 target policy rows and 54 calibration rows (per-policy,
pooled and each calibration source): counts, precision, recall, F1, FPR,
balanced accuracy, ROC-AUC and average precision. ROC-AUC and AP are
score-based and constant across policies on the same cohort. Compare
FPR and recall directly; a fall in FPR with a large recall loss may be
unacceptable. A target FPR above 5% is a generalization failure of the cap.
No inferential significance tests or operating-point claims. Smaller fit
sets mean comparison to Phase 5 is not a controlled threshold comparison;
fixed-0.5 Phase 6 is the paired baseline. Group disjointness does not rule
out campaign/source overlap. A future fresh dataset is necessary for
prospective evaluation. Do not select a production model here.

Outputs: results_phase6_audit and results_phase6. Only aggregate records;
no model binaries or raw URLs written. ChatGPT drafted protocol and code
at the author's request.
