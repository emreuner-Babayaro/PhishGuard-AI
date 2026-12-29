# PhishGuard AI — Phase 3A: exploratory representation robustness

Drafted December 29, 2026, after examining the Phase 1 and Phase 2 results,
before running any of these new candidate models on the actual training data.
The original experiments and protocols remain unchanged. This is an exploratory
follow-up, not a preregistration of an independent test: PhishStorm results are
already known. No new external performance claim is justified by this phase.

## Motivation and questions

The previous v1.1 random forest scored ~0.9967 grouped F1 on PhiUSIIL,
but on the recorded, domain-disjoint PhishStorm subset classified every
record as phishing (F1 ~0.7044, FPR 1.0, ROC-AUC ~0.4927). Scheme
and path distributions differ substantially between corpora. These facts
do not establish the cause of the failure.

- Q1: Does removing explicit scheme and leading www from lexical measurements
  improve exploratory external ranking or reduce false alarms?
- Q2: Does a hostname-only representation improve transfer relative to
  the full URL, and does adding generic hostname lexical features help?
- Q3: How much internal grouped F1 is lost or gained by these alternatives?

Expected directions are hypotheses, not results; report adverse outcomes too.

## Data and fixed design

Use the exact v1.1 PhiUSIIL CSV, canonicalization and deduplication, and the
reviewed PhishStorm archive with the prior Phase 2 parser. Verify hashes,
validation counts and installed scikit-learn/pandas versions against the
original v1.1 manifest. Use the same 5 grouped folds and seed 42. Ensure
zero canonical and domain overlap within each fold and both classes.
No web access, URL fetching, supplied website features, or label-derived
features. Use the same random forest hyperparameters (100 trees,
minimum leaf size 2, seed 42) for all candidates and threshold 0.5.

Four predefined representations:
1. full_original: exact v1.1 full features.
2. normalized_full: normalized host, no explicit scheme indicator, strip
   leading www, treat root slash as empty; use parsed path/query/fragment
   and host length/digit/percent counts plus userinfo/port indicators.
   Host is normalized to IDNA where possible; IPs are canonicalized.
   This changes several factors jointly; do not attribute any change to
   a single feature. Paths are still available and may capture source differences.
3. host_original: exact original eight host-only features.
4. host_lexical: normalized hostname with original host features and
   nine generic lexical features (alphanumeric, alphabetic and unique-character
   ratios, longest digit/letter runs, label count, max/mean label length,
   underscore count). No text vocabulary, token identities or class-conditioned
   features.

Twenty grouped fits, followed by one refit for each representation on all
cleaned PhiUSIIL rows. The grouped-fold comparison is paired and descriptive;
no significance test or hyperparameter search. Evaluate all four fixed
final models on the previously inspected PhishStorm cleaned and
domain-disjoint subsets; report accuracy, precision, recall, F1, FPR,
ROC-AUC, confusion counts, class/domain counts and largest-domain shares.
Use domain-disjoint external results for the exploratory overlap-aware
comparison. Do not infer missing schemes or modify the external dataset.

Report all models; no threshold calibration, no selection based on
PhishStorm, no live website verdict. In particular, lower FPR at the expense
of very low recall is not necessarily improvement; F1 alone can also mislead.

## Next phase

Before independent confirmation, specify a candidate and a new untouched
raw-URL benchmark, with a source/date/format audit, domain overlap checks
and a fixed threshold. Do not choose the benchmark based on model scores.
PhishStorm may inform this exploratory design but cannot serve as an
unseen confirmation set again. Grouping does not separate campaigns spanning
domains. Findings do not establish causal dataset bias or deployment readiness.

## Reproducibility

Preserve the original results and results_phishstorm directories.
Phase 3 writes to results_phase3 only, fails if that directory or its
.partial counterpart exists, and does not modify earlier files.
Record hashes of data, code, manifest and all refitted models.
The saved models are experimental; do not replace the current dashboard.
AI assistance: ChatGPT drafted the new protocol, feature representations,
code and synthetic tests. The author should review them, run the real-data
experiment and record findings, including failures.
