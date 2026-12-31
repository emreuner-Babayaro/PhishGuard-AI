# Phase 12A — development-only screening protocol amendment 1.1

Amended 2026-12-30 after the unscored Phase 12A v1.0 audit and AI-assisted
review (BLOCK), before any Phase 12A model fitting or selection predictions.
The original source, protocol, pin, audit and prior Phase 9–11.2 outputs
remain unchanged. Original v1.0 audit SHA-256:
`f08da914dcf859fa65deb43c45aa0aad58f75fd7909f50d4511ad8431a99d00c`.
The new executable imports the unchanged v1.0 candidate pipeline and split.
It verifies both source pins and the prior audit, reconstructs the exact
original inner memberships, and freezes a new separately named audit.
No selection results from v1.0 exist as reported by the investigator.

## Cohorts and candidates (unchanged)
See PROTOCOL_PHASE12A.md for the original July–August fit, September
calibration and September selection split, four-key isolation, identity
hashes, thresholds and fixed four-model configurations. All earlier
cohorts are reconstructed solely to verify the original audit; only the
original July–September 2024 fit cohort enters Phase 12A modeling.
October and both historical test cohorts are excluded from model fitting,
calibration, feature fitting, scoring and decision-making. The September
calibration and selection groups are contemporaneous domain partitions,
not temporal tests. Retain seed 42, same sample weighting (equal total
class weights), lexical/character features, candidate order, and exact
repeat checks. Add aggregate HTTPS, www, non-root path and query shares
per class and partition; no raw fields are exported. Record Python,
NumPy, pandas, scikit-learn, SciPy, threadpoolctl, tldextract, pyarrow,
matplotlib and requests package versions; the revised audit and screen
must use the same recorded environment.

## Historical exposure disclosure
The candidate list was designed after repeated examination of prior
historical tests. In particular normalized_full Random Forest is a
previously evaluated representation, not a novel model. Phase 9.2
historical calibrated-cap recall was approximately 51.8%/52.6% for
normalized_full versus 46.3%/47.2% for host_lexical in early/late tests.
The old outcomes inform the motivation; they are not an independent
assessment of any Phase 12A candidate. No Phase 12A threshold or model
parameter is adjusted using those historical scores. Both character
candidates remain fixed as defined in v1.0.

## Three distinct selection metrics policies
1. Fixed 0.5: secondary descriptive reference.
2. Calibrated cap: derive thresholds exclusively from benign inner
   calibration scores with the unchanged tie-aware nextafter rule. Fit,
   calibrate and freeze all four candidate score functions and both
   operating thresholds before any inner selection score is calculated.
   Evaluate these unmodified on selection, including FPR and recall
   under both URL and class-specific equal-domain weightings. The
   transfer FPR need not meet the empirical calibration cap.
3. Ranking-only selection cap (primary decision statistic): for each
   frozen model, including host_rf baseline, derive a separate
   threshold from benign **inner selection** scores using the same
   5% empirical URL FPR cap and tie-aware rule. Report achieved FPR,
   URL recall, equal-domain FPR/recall and other existing metrics.
   Tied-score discreteness can yield different realized FPRs below
   the cap; thus comparison targets a common cap, not necessarily
   identical realized FPR. No selection-derived threshold is used as
   an operating threshold, external inference threshold or deployment
   threshold. No fitting, vocabulary/scaler change or threshold
   optimization for external evaluation follows from selection scores.

URL recall = TP / phishing URLs, URL FPR = FP / benign URLs.
Equal-domain recall = unweighted mean of within-domain phishing recall
over domains containing phishing rows; equal-domain FPR = analogous
mean for benign rows. Mixed-class domains contribute separately to each
class denominator. Rank under the URL cap, not an equal-domain FPR cap;
domain FPR is descriptive.

## Pre-specified provisional decision
Use ranking-only results for all four. A nonbaseline model qualifies
only if URL-weighted recall is at least 0.020 absolute (two percentage
points) above host_rf AND equal-domain recall is not lower than host_rf.
All candidates and baseline must have achieved URL FPR <= 0.05 under
ranking-only policy. The two-point minimum is an investigator-chosen
practical margin, not a statistically validated significance cutoff.
An arithmetic tolerance of 1e-12 accounts only for binary floating-point
rounding in comparisons of rates/gains. Among qualifying candidates,
select highest URL recall, then highest equal-domain recall, then lowest
achieved URL FPR, then the original fixed candidate order for exact ties.
A candidate failing either gain condition does not qualify. If none
qualify, report no candidate rather than picking the highest score.
Report candidate-level gains, both weighting schemes, ranking cap
thresholds and frozen transfer metrics; all results remain optimistic
development outcomes. No confidence interval, significance, deployment
guarantee or external generalization claim.

## Designated future external dataset (before selection predictions)
Primary Phase 12B target: **Phishing and Legitimate Websites Dataset**,
Yadav et al., Zenodo version 1.0, DOI 10.5281/zenodo.21379702,
published 2026-07-15, CC BY 4.0. Publisher metadata describes 60,000
URLs (31,641 PhishTank phishing, 28,359 Tranco legitimate), with URL
features and screenshots. Official record: https://zenodo.org/records/21379702
(accessed 2026-12-30). The record's ZIP MD5 is
85937228498c1efffb2ee497389482a2. This choice is based on metadata,
not inspected individual records or performance. Raw URL column,
label mapping, actual unique counts, acquisition dates and independence
are NOT yet verified. Published date is not collection date; do not
call it prospective or temporally independent without documented dates.
The archive is large (~1.8 GB); later read only the documented URL/label
table as inert text, not screenshot/HTML or active URL content.

Before external inference: record immutable input SHA-256 and licensing,
verify URL/label columns and source labels, reject conflicts and invalid
rows and deduplicate exact/loose URL keys. Remove overlaps using canonical
and loose URL identities and registrable domains against ALL data used
or examined in earlier phases (including all prior source corpora and
PhreshPhish); use equivalent sample identity when available. Audit
source provenance, class/domain counts and concentration. Require at
least 500 benign and 500 phishing rows and at least 100 domains per
class after exclusion; if inaccessible, missing fields, ambiguous or
ineligible, stop before scoring and record the failure. No silently
switching target in response to performance; a different source would
require a separately dated amendment before external scoring. Shared
feeds and collection artefacts may remain despite exclusion.

The unused Nov 2024–Apr 2025 gap has no valid benign records, so cannot
provide an untouched two-class FPR/recall test. If a provisional model
qualifies, Phase 12B may refit it and host_rf using original development
fit and October calibration only, with new calibration-only operating
thresholds frozen before testing. A future explicit protocol and audit
are needed; this patch does not implement acquisition, fitting or
scoring for Phase 12B. No real URLs are resolved or visited. All
artifacts are aggregate only and old results remain preserved.
