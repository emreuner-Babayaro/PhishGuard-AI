# Phase 11 — Retrospective domain-weighted error burden and persistence

Version 1.1, amended 2026-12-30 after an AI-assisted Claude methodological
review of v1.0 and before any Phase 11 real-data diagnostics or inference.
The original v1.0 protocol SHA-256 is
0582e49ad297f7194fcd9fe08c2a0224834e9761a2e3bc4a04ad09d41bdd8d0c.
The amendment adds pre-run code/protocol pinning, isolates the development
helper output, adds two descriptive domain-size context fields and tests,
and clarifies interpretation. It does not change the underlying cohorts,
models, thresholds, error definitions or primary comparison. This is a retrospective descriptive error analysis, not
a new independent validation or prospective preregistration. The primary
representation and policy remain host_lexical / calibrated_cap. The fixed 0.5
policy is a secondary comparator. No alternate seeds or models are selected.

## Research question

RQ13: On the already-scored Phase 9 temporal cohorts, how does the aggregate
error burden of the ten Phase 10 models vary when URL rows are weighted equally
versus when class-specific registrable-domain groups are weighted equally?
How prevalent are errors made by all ten fixed models, and are those errors
concentrated in a small fraction of class-domain groups?

The prior seed experiment found consistently low recall and modest excess
false positives; it does not establish whether errors are broadly distributed
among domains or dominated by repeated records of a few domains.

## Cohorts and reproducibility gate

Use the identical local PhreshPhish v1.0.1 metadata, pinned environment, source
data provenance, July–September 2024 fit (250,892), October 2024 calibration
(20,541), early test (55,357), late test (95,047), and original exclusion gap as
in Phases 9.2 and 10. Require the original Phase 10 manifest
60d1f2054e5250d38adcb10f15c5f422b5f093998d979c922058ded1434e3a91 and
Phase 9.2 manifest
89720b6ac83ade67422b152072710d6031e7761ea61c499645aabfcfec14d4d9.
Verify the 18 output hashes, freeze records, earlier code and protocol hashes.
Reuse the original Phase 9.2 data gate, including exact Phase 9.0 and 9.1 audits,
release hashes, versions, memberships, and prior Phase 8 reference.

Reconstruct the same ten Random Forests using Phase 10's unchanged fit and
calibration function and seeds (42, 7, 19, 73, 101, 137, 211, 307, 401, 509).
Fit only on original fit data; derive thresholds using only original
calibration data. Check all 20 calibration metric rows against Phase 10, all
freeze metadata and threshold values (absolute tolerance 1e-12). Before
scoring use the original recorded thresholds, not changed or reoptimized
thresholds. Inference on only the two original test windows. Check all 40
test metric rows and all 8 aggregate seed decision-agreement rows against
Phase 10. Require exact keys and counts, numeric rates/thresholds within
1e-12, and ranking metrics within 1e-6. These gates verify aggregate
reproduction, not per-record prediction identity; no old raw predictions
were retained.

Before any data loading, capture Phase 11 code and protocol SHA-256 and
verify against the separately generated PHASE11_REVIEW_PIN.json record.
Record the snapshot in the partial freeze before fitting; verify it again
before training, target inference, manifest writing and finalization.
The earlier Phase 10 helper is called with an isolated subdirectory under
the partial output. It is expected to write exactly its freeze JSON; confirm
that it matches the returned freeze record. Unexpected artifacts block
before target inference and remain preserved. After recording its hash and
contents in the Phase 11 freeze, remove only the duplicate helper freeze and
its empty directory. The final output inventory remains unchanged.

Stop on any mismatch and preserve previous/partial folders; no loosening
tolerances, retries with alternate seeds, subset changes or threshold tuning.

## Diagnostic definitions (fixed before executing Phase 11)

For each period, policy and actual label separately, define an error as a
flagged benign record (false positive) or an unflagged phishing record
(false negative). A class-domain group contains all records of that actual
class in one original registrable-domain group; domains with both labels
participate once in each applicable class. Domain-count denominators must
reproduce the reviewed cohort's benign/phishing domain counts. Do not merge
the two time windows. The following are descriptive, not independent
replicates, and no domain or URL identities will appear in output.

* For each of 10 seeds: URL-weighted error rate (micro) = errors / class rows;
  equal-domain error rate (macro) = arithmetic mean of within-class-domain
  error fractions, one weight per class-domain. Both are class-specific rates,
  not overall accuracy. Report their difference (macro minus micro).
* Primary descriptive summaries (calibrated policy): average each rate
  and the paired difference across all ten fixed seeds; report both time
  windows and both classes. These means do not represent an ensemble.
* Persistent error: every one of the ten seeds makes an error on the same
  record. Report number of such records, URL-weighted share and equal-domain
  share (average within-class-domain persistent error fraction). Also count
  always-correct and mixed-decision records; categories are exhaustive.
* Report number of class-domain groups with any persistent-error record,
  and with all records of that class persistently wrong. A single-record
  domain can qualify; counts are not claims about every URL on a website.
* Aggregate concentration: separately within each period, policy and actual
  class, order anonymous class-domain groups by persistent-error record
  counts, take ceil(1% of all class-domain groups),
  and divide their summed error count by the total persistent-error count.
  If there are zero persistent errors the share is undefined (JSON null /
  blank CSV). Ties have equal counts and cannot change the share. This
  describes error volume, not a ranked list of domains.
* Domain-size context: report number of class-domain groups with exactly one
  record, and the fraction of all class URL rows held by the largest
  ceil(1% of class-domain groups) by total class rows, separately within the
  same period, policy and actual class. The size-ranked and error-ranked
  groups need not be the same. These are descriptive context, not a
  controlled comparison, causal explanation, or named domain list.
* Repeat the same definitions for fixed threshold 0.5 as secondary analysis.
  No tests of statistical significance, bootstrapping, feature explanations,
  counterfactual URL modifications, live URLs, per-URL scores or thresholds
  optimized on test data.

Record aggregate numbers for all periods, policies, and labels regardless of
direction of effects. No domain-level output, group identities, small named
groups, raw predictions, model binaries or URL examples are exported. Use
existing offline lexical extractors; no embedded URL is visited, resolved,
or fetched.

## Output and interpretation

Write eight aggregate output files plus manifest only into results_phase11
(via .partial, verify hashes before final rename). The manifest records
phase10/9 references, exact cohorts, frozen thresholds, source/protocol
hashes, and replay gates. The prior results remain untouched.
The same cohorts and fixed models were previously scored. The two periods
can share domains with each other; URL counts are not independent, domain
counts differ across classes, and domain weighting changes the estimand.
The ten seeds are correlated and not a sampling distribution. No causal
explanation, independent new validation, deployment guarantee, or universal
5% false-positive constraint follows. Any later model improvement must
be separated from this analysis and tested on a genuinely untouched cohort.
