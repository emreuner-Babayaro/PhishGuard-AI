# External protocol amendment: PhishStorm recorded-form stress test (1.1)
Dated December 29, 2026. This amendment was drafted after the PhiUSIIL v1.0/v1.1
experiments and file-format inspection, but before any external model prediction
or score. Retain the original external protocol and logs. The initial official
ISCX-URL2016 Phishing.csv was inspected: 15,367 rows and 80 columns, no raw URL
field. It was not evaluated. The replacement is selected on input availability,
not model performance.

## Dataset and provenance
Samuel Marchal (2014), PhishStorm - phishing / legitimate URL dataset, Aalto
University. DOI: 10.24342/f49465b2-c68a-4182-9171-075f0ed797d5.
https://research.aalto.fi/en/datasets/phishstorm-phishing-legitimate-url-dataset/
Cite S. Marchal, J. Francois, R. State, T. Engel (2014), "PhishStorm: Detecting
Phishing with Streaming Analytics", IEEE TNSM, 11(4), 458-471.
The official page reports 96,018 URLs, balanced between classes, with domain
containing URL strings and label 0 = legitimate, 1 = phishing. Use only those
two columns. The archive is not redistributed with the code; obtain it at the
official source and check its terms before redistribution.

Reviewed zip SHA-256:
14f9cc826544f7e416bd88d3d247c4a86f35600b661f33347d059ace7bf63949
Reviewed inner CSV SHA-256:
f7229c4f5f105a74f5b72df71ed8154f9fca10b6535b488192434fd988c848d3

## Confirmatory scope and representation limitation
PhishStorm is an older, separately published corpus, not a future time test.
In the preliminary file inspection all valid input URL strings lacked an
explicit scheme. Preserve that representation exactly; do not add http or
https, decode URLs or fabricate missing fields. Because the v1.1 feature
is_https depends on an explicit scheme, this is a recorded-form distribution
shift stress test, not an unbiased estimate of full-URL field performance.
E1 (descriptive): grouped full-URL F1 on PhiUSIIL is expected to exceed the
PhishStorm domain-disjoint F1. E2 (descriptive): PhishStorm FPR is expected to
exceed grouped PhiUSIIL FPR. These hypotheses do not identify causes. Report
every outcome; no changes after scores except explicitly marked exploratory
work. Keep the old ISCX hypothesis in its separate unexecuted protocol.

## Parsing and cleaning
The file fails strict UTF-8 and Windows-1252 decoding; use Latin-1 for byte
preservation, without guessing original encoding. Candidate records are
nonblank LF-delimited physical lines. Parse each independently using strict CSV
quoting; require 14 fields, first domain and last label, labels 0/0.0 or 1/1.0.
Reject malformed lines, invalid labels, empty or control-character URL fields
(C0 and C1); never join broken records or infer labels. Counts are physical
lines and not necessarily original logical records. File-format inspection
using this rule (no model inference): 95,977 nonblank candidate lines; 65
malformed lines; 2 control-character URL fields; 95,910 usable before URL
validation (48,009 legitimate, 47,901 phishing, all without explicit scheme).
Retain those records only if v1.1 parsing produces a plausible hostname (dot
or colon, no comma/space/tab). Report such exclusions by class. Then use v1.1
canonicalization to discard conflicting-label keys and duplicate keys. Report
counts and cross-data exact canonical, loose, and registrable-domain overlap.

## Frozen evaluation
Use original v1.1 Random Forest saved in results/model.joblib (SHA-256
3388454d00f286151bb9ae2b5b6d4f2e852382b29c41ce5c34008b5287b0e834),
threshold 0.5, full URL features as originally implemented; no retraining,
calibration, tuning, filling schemes or changes to original features. Require
the original PhiUSIIL data hash and validation counts from the v1.1 manifest.
Evaluate all cleaned records and the subset whose registrable domains do not
occur in the original cleaned training set. Predefine accuracy, precision,
recall, F1, FPR, ROC-AUC, confusion matrix, class counts, domain counts, and
largest-domain share; domain-disjoint results are primary for overlap-aware
comparison, but cannot remove source or formatting differences. If a subset
is missing either class, report counts and confusion only (other metrics
undefined). Compare structural shares and feature summaries, not causal
effects. No statistical significance inference. Do not visit any URL.
Outputs go into results_phishstorm; never overwrite or rerun the original
training results. Record exact hashes in the output manifest. The dashboard
for ISCX is intentionally unchanged; review PhishStorm CSVs after execution.
AI assistance: ChatGPT drafted this amendment and adapted Claude's Phase 2
code; author reviews the protocol, runs the experiment and records outcomes.
