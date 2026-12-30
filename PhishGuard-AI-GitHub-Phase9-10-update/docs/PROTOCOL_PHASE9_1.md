# Phase 9.1 — Pre-inference correction for chronological calibration

December 30, 2026. This amendment supplements, and does not overwrite,
`PROTOCOL_PHASE9.md`. It follows the ineligible Phase 9.0 audit
(SHA-256 9c64c14153983db4e7076d95460070c40ab4e2fae755fd570ed77784bb777be9).
No model has been fitted or evaluated in Phase 9. The pinned PhreshPhish
v1.0.1 revision is eca603e0ecd4f698f8d4d226c088659e72681239.

## Reason and scope

Original March-April 2025 calibration contained no benign records even
before overlap exclusions: March had 5,678 phishing and zero benign,
April had 2,800 phishing and zero benign. After cleaning and exclusion,
4,607 phishing and zero benign remained. The 5% benign false-positive
calibration rule was consequently undefined. The audit correctly failed
the existing minimum-class/domain gate.

The latest calendar month containing both labels before the original
calibration window and its preceding one-class gap is October 2024
(14,874 benign and 24,212 phishing before cleaning). Use that complete
month as calibration; fit strictly earlier. This decision uses calendar
and class coverage only, not scores or test performance. October's
post-exclusion eligibility remains unknown until the revised audit.
If it fails, stop. Do not silently try dates, remove domain gates, or
tune thresholds using future test outcomes.

## Amended windows (half-open)

- Fit: 2024-07-01 to 2024-10-01 (July-September 2024).
- Calibration: 2024-10-01 to 2024-11-01 (October 2024).
- Unused gap: 2024-11-01 to 2025-05-01 (November-April). No record in this
  gap may contribute to model fit, weights, calibration, or evaluation.
- Early test: 2025-05-01 to 2025-09-01 (unchanged).
- Late test: 2025-09-01 to 2026-01-01 (unchanged).

**Freeze both actual test memberships, not merely dates.** Reconstruct
Phase 9.0 from the identical projected data and the unchanged original code,
verify all original cohort/cleaning/overlap aggregates and the two ordered
row-index SHA-256 values, then retain the original test cohorts unchanged:
early 55,357 rows; late 95,047 rows. In particular, continue excluding test
overlap with every valid record before May 2025, including the unused gap.
These gap records are only a conservative exclusion reference; they do
not participate in fitting or calibration. The late test retains its
original extra exclusion against early-test URL/sample keys. Thus the
same previously audited test population cannot change in response to
the development-window amendment. The new training population is smaller;
the resulting study estimates performance with an older model and calibration.
No prospective or causal claims about drift are justified by this change.

Within the new fit and calibration windows, use identical cleaning, label
mapping, canonical/loose keys, sample IDs and bundled PSL grouping. Keep
calibration disjoint from every valid raw fit domain/key/sample. Retain all
original minimum coverage and temporal/overlap gates: both classes have at
least 100 retained rows and 100 distinct domain groups in each role.
Save gap class coverage, new cohort counts/hashes, original audit hash,
new protocol/code hashes and all new aggregate CSV hashes in a separate
results directory; do not replace the original unsuccessful audit.

All planned modeling, threshold, contrasts, bootstrap and aggregate-only
publication rules of Phase 9.0 remain unchanged. The present package
implements only the amendment audit. Actual evaluation remains held until
this audit is reviewed and passes. Report both audit attempts in the
research log and manuscript. The corpus' missing benign-month coverage,
older training/calibration, collection shift, shared feeds and preserved
test exclusions are limitations; month-specific outcome interpretation
must acknowledge missing classes in some months.
