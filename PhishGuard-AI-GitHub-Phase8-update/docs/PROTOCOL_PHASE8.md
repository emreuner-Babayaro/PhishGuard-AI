# Phase 8 — domain-cluster uncertainty and error burden (v8.0)

Status: protocol and software drafted before Phase 8 computation. Phase 7
outcomes were already known. This is retrospective, exploratory analysis of
the fixed fourth-corpus cohort, not a new independent validation or threshold
optimization.

## Fixed evidence and replay gate

Use the original Phase 7 outputs and audit (all manifest-listed output hashes,
audit hash and pinned Phase 7 manifest digest), original code and exact four
datasets, pinned packages and Phase 6 reference. The Phase 7 model binaries
were deleted at the end of its run. Therefore reconstruct both random forests
using the unchanged Phase 7 source-only procedure and seed, unchanged
fit/calibration group indices and weighting. Recompute and compare the
complete audited partition data with the saved pre-inference audit; do not
continue on a mismatch. Wangchuk labels remain count-inferred and require the
same explicit acceptance. No target rows in fit or calibration.

Compare reconstructed threshold records and individual source caps to originals
with absolute tolerance 1e-12 (no relative tolerance); compare all 24
calibration records and six target records, including exact confusion and
class counts. Count-derived metrics must agree within 1e-12; recorded AUC and
average precision within 1e-6 absolute, to accommodate numerical ranking
differences from parallel floating point reductions. Use the *original*
recorded thresholds for target prediction. Recreated models must come from
this process's private temporary directory; record whether the serialized
model SHA-256 matches original, but do not require byte identity. Matching
aggregates do not establish per-URL score or prediction identity because
original row-level predictions were never retained. If any gate fails, stop:
preserve the original results and investigate; do not loosen tolerances or
alter the split/threshold to force agreement. No original results overwritten.

## Statistical analysis

Primary comparison: Phase 7 host_lexical + worst_source_cap versus
host_lexical + fixed_0_5, with unchanged thresholds. The primary estimates
remain URL-weighted FPR and phishing recall. Secondary: all six policies'
URL-weighted FPR, recall, F1, precision and balanced accuracy. Report
point estimates and 95% percentile domain-cluster bootstrap intervals.
Use 2,000 draws and NumPy default_rng seed 80742. A cluster is the same
registrable-domain key used during Phase 7. Each replicate draws D domains
with replacement from D observed groups; includes all URLs in each sampled
cluster, with multiplicity; mixed-class groups are resampled jointly. Share
the same multinomial domain counts across all configurations, including the
paired primary-minus-baseline differences. Discard (do not redraw) replicates
lacking either class, report the valid count, and fail if fewer than 1,900
are valid. Define precision/F1 as zero when their denominators are zero.
Use NumPy's linear 2.5th/97.5th percentiles. Report whether the primary
point estimate/interval exceed the 5% reference line descriptively.
No p-values or multiplicity-adjusted significance claims. Do not infer
probability-calibration or external FPR guarantees. Intervals reflect
finite-cohort domain variability conditional on this reconstructed fixed
training run, not model-training variation, temporal drift, shared campaign
correlation, label uncertainty, or general population sampling.

## Error concentration and prevalence scenarios

For each configuration, compute equal-domain averages of within-domain false
positive rate over domains containing legitimate labels and within-domain
recall over domains containing phishing labels. Report both URL-weighted and
domain-weighted rates and eligible domain counts. Aggregate the share of all
class-specific errors (FP or FN) contributed by the largest ceil(1%) and
ceil(10%) of class-containing domains ranked by error count. If no errors,
report share as zero. No domain names, per-domain values, row IDs, URL
strings, feature records or per-row scores exported.

For illustrative prevalence 0.1%, 1%, 5%, and 10%, calculate expected
TP/FP/TN/FN counts per 10,000 URLs, hypothetical alert precision and costs
FP + k*FN for k=1,10,100. These are unitless scenarios conditional on
transporting observed class-conditional rates unchanged (not field forecasts
or an operational recommendation). Include all six configurations; do not
select a different primary result or tune decisions. No probability estimates
for individual websites.

## Outputs and boundaries

Write only aggregate artifacts into a new results_phase8 directory plus
a manifest describing inputs, hashes, gate outcomes, replay and bootstrap
details. Keep all raw data and temporary models local; no website requests
or DNS lookups, no raw URL strings or domain identifiers in output. A distinct
partial folder may remain after failure; do not delete previous results.
This analysis does not establish that nominal 95% intervals have coverage
under dataset shift. Report label mapping inference, shared upstream sources,
previously inspected target, single fit/split, and limited effective domain
coverage. Phase 7's 5% external cap failure remains unchanged.
