# PhishGuard AI — Phase 12B pre-screening addendum

**Date:** 2026-12-30  
**Status:** Protocol decision recorded after the unscored Phase 12A v1.1 audit and AI-assisted review, before Phase 12A fitting and selection scoring as reported by the investigator. This addendum is a separate prospective specification for the external evaluation; it does not edit or supersede the Phase 12A v1.1 candidate-selection rule or pinned files.

## Referenced records

- Phase 12A v1.1 pin SHA-256: `bc9232541511cb66d8b9d641caabfcf1a950591b92985f6ac3f2ac488e5d3135`
- Reported original Phase 12A v1.0 audit SHA-256: `f08da914dcf859fa65deb43c45aa0aad58f75fd7909f50d4511ad8431a99d00c`
- Reported amended Phase 12A v1.1 audit SHA-256: `e8006d0b3b9f93213d571708a3e5022c5b2afe3a7488b9a34b3036f3c8538d22`
- Investigator-reported verification: 160 tests and 8 subtests passed, original memberships unchanged, all partitions eligible, no fitting or predictions.
- Designated external target: Yadav et al., *Phishing and Legitimate Websites Dataset*, Zenodo version 1.0, DOI 10.5281/zenodo.21379702; release 2026-07-15, archive MD5 `85937228498c1efffb2ee497389482a2`. Source record: https://zenodo.org/records/21379702. No source URLs or scores have been examined for the external evaluation. The published date is not a verified collection date.

The original actual audit files remain on the investigator's computer. The reported hashes and counts are not independently reconstructed here. The review is AI-assisted, not academic peer review.

## 1. External audit and structure guard (before any external scoring)

Retain all eligibility, sampling, provenance, licensing and overlap rules in PROTOCOL_PHASE12A_V11.md. Acquire the exact designated v1.0 artifact; verify recorded archive MD5 and capture a SHA-256 for the archive and the exact URL/label table. Resolve label encoding from documentation, and establish the fixed, valid, deduplicated and previously unexposed holdout with all mandated identity exclusions. Do not visit, resolve or execute contents from any URLs. If either class contains fewer than 500 valid URLs or fewer than 100 registrable domains after exclusions, or provenance/labels/identity exclusions cannot be verified, STOP without scoring. Report attrition, reasons and failure; do not relax exclusions or substitute a dataset after viewing results.

On the final external cohort, compute per-class aggregate HTTPS, www, non-root path and query shares using the unchanged offline parser and definitions from the amended Phase 12A audit. Record absolute class-share differences and class/domain counts before fitting/scoring. If the non-root path share OR query share differs between labels by more than 0.20 absolute (20 percentage points), mark a collection-structure warning. If the selected candidate is normalized_full_rf, any performance result on such a cohort is **structure-confounded / descriptive only**, not confirmatory, regardless of the numerical success criteria. Aggregate class contrasts do not prove causation. This warning does not authorize choosing another candidate, adjusting the cohort, accessing active URLs or recomputing thresholds from external data. Host-only comparisons may also reflect collection biases; report all diagnostics and avoid a deployment or universal generalization claim.

The 20-point guard is an investigator-chosen practical cutoff, not a hypothesis test. Prior development structure is already known: reported inner-selection non-root path share is 83.90% benign vs 41.60% phishing, a difference of about 42.30 percentage points. This motivates guarding against structural collection effects; no external structure or performance has been observed.

## 2. Comparison and operating thresholds

Primary comparison: the one provisional Phase 12A v1.1 qualifying candidate, if any, versus host_rf. If no candidate qualifies, stop the candidate-confirmation path and report no improvement; do not select a runner-up. Refit both models with their unchanged configurations and seed 42 using only the original audited July–September 2024 fit rows. Fit all preprocessing exclusively on that fit cohort. Use only the original October 2024 calibration cohort to derive each model's operating threshold by the original tied-score-aware 5% empirical URL FPR procedure. Freeze both score functions, operating thresholds, environment, protocol and audit hashes before external prediction. The September ranking-only thresholds are prohibited as operating thresholds.

Score the eligible external cohort once with these frozen functions and thresholds, retaining only aggregate results and hashes. The external labels are used for measurement and uncertainty, never tuning, threshold selection, fitting, model choice or cohort changes. Do not compute or adopt new thresholds from external labels. Do not alter Phase 12A selection after screening. If the audit or inference gate fails, preserve the record and stop.

## 3. Primary estimand and success criterion

Primary estimand: paired absolute URL-level phishing recall difference (provisional candidate minus host_rf) at the two frozen calibration-derived operating thresholds. This is a comparison at a common **calibration target** and potentially different external realized FPRs, not an externally matched-threshold comparison.

For an eligible, non-structure-confounded external comparison, label the prespecified constrained improvement criterion as met only if ALL of these conditions hold:
1. Candidate and reference observed external URL FPR are each at most 0.05.
2. The candidate's marginal 95% domain-cluster bootstrap FPR interval upper endpoint is at most 0.05; thus uncertainty is not ignored when assessing the candidate's cap.
3. The candidate's observed URL recall gain is at least 0.020 absolute and the lower endpoint of the paired 95% domain-cluster bootstrap interval for the gain is strictly above zero.
4. The candidate does not have a lower observed equal-domain phishing recall than host_rf.

The 0.020 practical margin is preserved from screening; the CI criterion tests exclusion of a zero difference, not proof that the population gain is at least 0.020. The equal-domain gate is descriptive, not a formal noninferiority test. Use a tolerance of 1e-12 only for floating-point arithmetic at observed practical boundaries. The baseline cap criterion prevents claiming a comparison that ignores a failed reference target. If any criterion fails, report the primary comparison and all diagnostics as not meeting the prespecified success criterion; do not change the model, thresholds, margin, weighting or result. If the structure guard triggers for normalized_full_rf, report descriptive results without a confirmatory-success label.

## 4. Domain-clustered uncertainty and reporting

Use paired cluster bootstrap by registrable domain on the fixed eligible external cohort. Draw the same number of domain clusters as in the original cohort with replacement, uniformly over distinct domains, preserving all their URL records and both models' predictions, including mixed-label domains. Use the same resampled clusters for both models. Compute URL-weighted recall, URL FPR and corresponding paired differences; repeat for class-specific equal-domain recall/FPR (each draw of a domain contributes its within-class rate once in that replicate). Preserve the unchanged denominators and classification thresholds. Use 5,000 replicates with fixed NumPy RNG seed 20261230 and two-sided marginal 95% percentile intervals (2.5th and 97.5th percentiles). If a replicate lacks a class, omit that replicate for the four paired class metrics and count it; require at least 95% valid replicates or report uncertainty inadequate and no success classification. No resampling or retuning of training models is implied. Report point estimates, confidence intervals, actual FPR for both models, URL counts, domain counts, class-specific domain concentration, all four confusion-matrix counts, and descriptive fixed-threshold equal-domain metrics. No claim of formally multiplicity-adjusted simultaneous confidence.

Bootstrap intervals are conditional on the fixed models and observed cohort, assume meaningful domain clusters, and do not remove feed/source biases or account for training seed variation or temporal drift. A single unexposed audited corpus, even with clear results, cannot establish deployment safety or universally generalizable performance. Publication date alone is not temporal independence.

## 5. Freeze and provenance

This dated addendum is immutable after the start of Phase 12A screening. Its SHA-256 is recorded in the accompanying checksum file and the research conversation before screening. Keep the Phase 12A v1.1 protocol, source, pin and original audits unchanged. The current Phase 12A screening code does not enforce this addendum; the researcher must verify its checksum and preserve it separately. A future Phase 12B implementation must pin and enforce its hash and the exact external audit and model/threshold freeze. No Phase 12B scoring is authorized by this addendum alone. Subsequent changes must be separately dated and disclosed, without retroactive relabeling of results.
