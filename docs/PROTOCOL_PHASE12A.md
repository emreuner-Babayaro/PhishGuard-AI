# Phase 12A — Development-only candidate screening

Version 1.0 drafted 2026-12-30 after Phase 11.2 retrospective results and
before new development splits, fitting or scoring. Reference Phase 11.2
manifest SHA-256:
1080dd6440d6ee189c26f179a9b90215b09af594baa68b9ee6b13bcaf7ba0e65.

RQ14: Can a fixed alternative representation/classifier improve recall
relative to the hostname lexical RF reference at an empirical development
selection FPR <=5%? The original Phase 11.2 URL-weighted recall is about
46–47%; its two test cohorts have already been examined repeatedly and
cannot establish independent evidence for any new model.

## Inner development split
Verify all prior Phase 9.2/10/11D/11.2 aggregate references, original release,
source pins, old audit and ordered cohort identities. Reconstruct all
original cohorts solely for the audit gate; pass ONLY the original
July–September 2024 fit frame (250,892 rows) to the new pipeline.
October 2024 calibration, early/late tests, and other existing datasets
are not used for new candidate fitting, calibration, selection or prediction.

Train on July–August of the original fit frame. Remove September rows
overlapping that inner fit by any of the four audited identity keys
(domain, key, loose_key, sample). Partition retained September by a
deterministic, label-independent SHA-256 domain bucket: first digest byte
of "phase12a-inner-sep-v1:"+domain <128 goes to inner calibration; the rest
to inner selection. These two groups are contemporaneous, not temporally
ordered. Remove residual identity-key overlap with calibration from
selection, retaining calibration preferentially. Report ordered row hashes,
counts and exclusions, class/domain counts and concentration; require
pairwise identity disjointness, row conservation, minimum 100 distinct
domains and 100 rows per class in all groups, and at least 500 benign rows
in each inner calibration and selection. If any group fails, stop, do not
search alternative salts/partitions. Audit first, review and record the
exact audit.json SHA-256; screening requires it and exact recomputation.

## Candidates (no tuning)
All candidates use the same reviewed inner fit rows, equal class-balanced
per-row weights, and seed 42. No use of prior tests for candidate or
threshold selection. Fixed list:
1. host_rf: existing 17-feature hostname lexical Random Forest reference,
   100 trees/minimum leaf 2, original parallel fitting, serial predictions.
2. normalized_full_rf: existing normalized full URL summary representation,
   same RF parameters; compare retained structural information.
3. host_char_lr: character 3–5 gram TF-IDF of existing normalized hostname
   (no raw path/query values, min document frequency 3, at most 50,000
   features, sublinear term frequency, fixed L2 normalization default),
   logistic regression, liblinear, C=1, max_iter=1000.
4. host_hybrid_lr: same host TF-IDF plus standardized existing hostname
   lexical features; same logistic regression settings.
Vocabulary and scaler fit on inner fit only; all scores are computed offline.
Models and vocabularies remain in RAM and are not published or saved.
No feature importance, raw examples, per-row scores or model binaries.

Use serial inference and require exact equality across two predictions
of each same fitted model/matrix. Limit numerical threadpools to one for
logistic fitting and all prediction. This is same-object repeatability,
not independent training or cross-platform reproducibility. Block on model
nonconvergence or any invalid score/repeat. Derive primary policy threshold
from benign inner calibration scores using existing tied-score cap rule;
require calibration FPR <=5%. Secondary fixed .5 is not used for selection.
Fit and calibrate all four first, freeze thresholds and audit before any
inner selection scoring. Record complete metrics for both policies and all
candidates, no individual records.

## Provisional rule and future validation
Primary screening decision: a nonbaseline candidate qualifies if its
inner selection calibrated FPR <=5% and recall is strictly above baseline
recall on that same cohort. If multiple, choose maximal recall, then lowest
FPR, then listed order. If none, explicitly return no candidate met rule,
not a deployment recommendation. No significance tests or confidence
claims. Inner selection outcomes are optimistic for chosen candidate.
This phase does not establish performance on an untouched dataset.
A later separately specified phase may refit the frozen provisional candidate
and baseline using all original fit rows and October calibration, then
evaluate on genuinely untouched data selected and audited before scoring.
Do not reuse historical test sets for selecting or validating improvement.
Keep all prior results and failed runs. Aggregate-only outputs and hashes,
no URL resolution/visits, no threshold or model changes based on test data.
