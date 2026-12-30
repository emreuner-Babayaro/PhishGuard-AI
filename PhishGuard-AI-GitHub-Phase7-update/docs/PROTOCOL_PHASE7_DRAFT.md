# Phase 7 — Fourth-corpus external generalization (draft, 2026-12-30)

Status: source selected using public dataset metadata only; no models fitted,
target predictions generated, or performance results inspected. Draft for
independent critique and schema checks, not a final preregistration.

## Candidate source

Wangchuk, T. (2026). *Phishing URL dataset* (Version 1) [Data set].
Mendeley Data. https://doi.org/10.17632/3jddhy2f6s.1

Official landing page: https://data.mendeley.com/datasets/3jddhy2f6s/1
Published January 9, 2026. CC BY 4.0. File: dataset2.csv.
The publisher reports 149,726 URLs, 94,919 legitimate and 54,807 phishing,
using Common Crawl (CC-MAIN-2024-33) and PhishTank. Raw CSV schema, binary
label semantics and class counts must be verified from the downloaded file
and author documentation. No inferred mapping or silent correction.
The target shares possible upstream feed origins with earlier data. It is
a newly evaluated retrospective corpus, not a strict future-time holdout.

## Proposed design (freeze after review, before fitting or target inference)

Use the original Phase 1–6 training sources (PhiUSIIL, PhishStorm, URL-Phish).
Verify their bytes and previous experiment/code/protocol identifiers. 
Drop cross-source canonical or loose-key duplicates on all source copies,
including conflicting labels. Keep shared domains within training only;
remove residual domain/key overlap between source-only fit and calibration.
One seed-42 group split, 20% of training domain groups for calibration.
Retain original Phase 5 class/source weighting and random forest settings
(100 trees, min_samples_leaf=2). Train one fit each for normalized_full and
host_lexical. Freeze both models and the three decision thresholds per model
(fixed 0.5, pooled empirical 5% benign FPR cap, worst-source 5% cap across
all three training sources), before any target inference. Do not calibrate
probabilities or select a winner based on target performance.

The primary target cohort excludes any canonical, loose-key or registrable
domain match with the union of the three original cleaned sources, not only
the retained fit rows. Apply existing strictly defined input cleaning.
Audit class counts, unique domains, largest group share and exclusions
before evaluating; require at least 100 rows and 100 distinct domains per
class in each source fit/calibration partition and primary target. If
ineligible, stop and record the failure; no fallback chosen by performance.
Primary comparisons: all two representations by three policies on
the identical untouched target cohort, report six rows irrespective of
outcomes. Report calibration metrics for pooled and each source. Include
confusion counts, recall, FPR, F1, precision, accuracy, balanced accuracy,
ROC-AUC and average precision. The primary question is whether the
worst-source cap transfers to the fourth corpus while retaining recall;
the empirical 5% cap is not a guarantee or operational requirement. 
Comparison is descriptive, with no independence/significance or novelty
claim. No final deployment recommendation. Do not visit or resolve URLs;
parse only text. Do not publish raw URL strings in results or GitHub.

## Open review items

Confirm CSV encoding, header, label definitions and documented totals.
Check whether the target shares datasets or collection dates with prior
sources. Confirm protocol before using the target for inference. Record
any deviations or failed audits explicitly.
