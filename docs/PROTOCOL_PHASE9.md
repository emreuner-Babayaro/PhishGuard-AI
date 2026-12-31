# Phase 9 — Temporal robustness in PhreshPhish (v9.0-prep)

Drafted December 30, 2026, before acquisition/audit or fitting on PhreshPhish.
Phase 8 results are known. This is a retrospective temporal generalization
experiment within one new corpus, not a prospective test and not a claim of
independent feeds or deployment readiness.

## Source and provenance

Use the official PhreshPhish v1.0.1 release,
https://huggingface.co/datasets/phreshphish/phreshphish (CC BY 4.0,
anti-phishing research). Dalton et al. (2025), *PhreshPhish: A real-world,
high-quality, large-scale phishing website dataset and benchmark*,
https://arxiv.org/abs/2507.10854. Documented totals: 498,255 train records
(276,729 benign; 221,526 phish) and 168,060 test records (91,260 benign;
76,800 phish), total 666,315. The tag was moved by maintainers to correct
README class counts without changing the data; resolve it once to a full
commit SHA and record every shard path, provider file metadata when present,
projected row counts and SHA-256. See maintainer replies in
https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14
(date is capture date; row-level feed attributions are undisclosed).
Only the sample ID, URL string, label and collection date are projected
from provider Parquet shards via byte-range reads. HTML, target/brand,
language and other columns are not selected. No URL from the dataset is
visited, resolved, or rendered. Do not distribute the local metadata.
The download hashes verify the local projections, not the entire upstream
Parquet byte files or their original raw HTML.

The authors use temporally separated partitions within each class, with
different class cutoffs. For a common calendar cutoff across both labels,
combine the two released splits solely for this new retrospective analysis,
retaining the original split as audit metadata. This deliberately is NOT
the official PhreshPhish benchmark or a comparison to its benchmark scores.
The release's sampling, cleaning, prior temporal partitions and leakage
filtering shape the pool. Phishing feed provenance overlaps with earlier
datasets (e.g. PhishTank); source-level independence is not established.
Benign collection practices and temporal class coverage vary. We do not
infer date from publication year, URL text, or a file modification time.

## Fixed date windows (all timestamps are collection days; half-open)
- Fit: 2024-07-01 through 2025-02-28.
- Calibration: 2025-03-01 through 2025-04-30.
- Early future test: 2025-05-01 through 2025-08-31.
- Late future test: 2025-09-01 through 2025-12-31.

These dates are preselected from documented initial July 2024–March 2025
coverage and the release's March–December 2025 extension; feasibility on
the actual projection is unknown. Count and exclude invalid date/URL rows;
stop for an out-of-range date or unknown label. Label mapping is documented:
benign=0, phish=1. Accept explicit HTTP(S) URLs with plausible host and no
control characters. Use the earlier parser, registrable-domain grouping
(bundled PSL, private suffixes included), canonical key and loose key.
Deduplicate within each period, dropping records whose canonical key, loose
key or source sample ID has conflicting labels *within that period*;
retain the first occurrence in collection-date/original-order sorting for
each key. Never allow future labels or records to change earlier partitions.
For calibration, exclude any row sharing domain, canonical key, loose key
or sample ID with any valid raw fit row. For either test, exclude overlap
with any valid raw fit or calibration record, even if a development row
was later removed by within-period cleaning. Late test also excludes
any canonical/loose URL key or sample ID observed in valid early test;
early/late test domains may overlap, and their count is reported. This
preserves no development-domain leakage while retaining repeated
*domains* in distinct future windows; it also means late test evaluates
new URL keys, not the entire late web traffic. Global fitting/cleaning
across time using future labels is prohibited. All fit/calibration/test
sets must have >=100 rows and >=100 registrable-domain groups per class;
record class proportions and largest domain share. Record raw and retained
counts per month, class and publisher split. If the date or eligibility
gate fails, preserve and review the audit; any amendment must be written
before model fitting or predictions. Do not adjust dates based on model scores.

## Planned evaluation (not implemented or executed in this prep package)
Primary representation is the pre-existing host_lexical; secondary
normalized_full. Same random forest configuration as Phase 5 (100 trees,
min leaf 2, seed 42), class-balanced fit weights, no hyperparameter tuning.
Fit each representation only in fit window. Calibrate a single empirical
5% false-positive cap using only benign calibration scores (same tied-score
threshold rule as Phase 6); also report fixed 0.5. Freeze both models,
feature schema and thresholds before either test window. Neither test
participates in model choice, fitting, calibration, threshold selection or
feature normalization. Primary comparison: late minus early URL-weighted
FPR and recall at host_lexical calibrated threshold, and whether each
observed FPR meets 5%. Secondary: fixed .5, normalized_full, precision, F1,
balanced accuracy, ROC-AUC, average precision, counts and equal-domain
metrics; conditional domain-cluster uncertainty, jointly resampling domain
groups across the two test periods to preserve shared-domain dependence
(and report invalid draws). Descriptive exploratory estimates, not causal
effects of calendar time; changing collections/class composition or
campaigns can drive observed changes. No claim that a 5% calibration
cap transfers to either test period. No live URLs, raw predictions,
per-domain identifiers or model binaries in public outputs.

## Audit / integrity
Verify exact earlier Phase 8 aggregate manifests and original Phase 8
code/protocol. Only six CSV/JSON outcome hashes are required; original PNG
is checked when it exists, not confused with recreated review graphic.
Do not overwrite previous experiments. Audit input and code hashes,
window definitions, eligibility, index digests and aggregates; preserve
reviewed audit before any new fitting. Verify exact installed earlier
modeling library versions. The final evaluation will recompute and match
the reviewed audit. Report software simulations and actual runs separately.
No actual PhreshPhish acquisition or model result has been obtained in the
development environment.
