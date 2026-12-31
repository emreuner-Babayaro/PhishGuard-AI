# Research protocol (version 1.1, 2026-12-29, before any run on the real dataset)

## Questions and hypotheses (untested)
- RQ1: Do URL-string models beat a no-skill baseline? H1: all three have higher F1 and ROC-AUC.
- RQ2: How does domain-grouped validation change performance? H2: grouped F1 is lower and FPR higher than random splitting.
- RQ3: How much depends on scheme and path? H3: host-only features score materially lower than full features.
  A difference would show reliance on scheme, path or query information. It would **not** by itself prove
  collection bias, since that information can be a real phishing signal; the audit table is descriptive too.
  Telling the two apart needs independently collected data.

## Data
UCI PhiUSIIL, id 967: https://archive.ics.uci.edu/dataset/967 (CC BY 4.0). Prasad & Chandra (2024),
https://doi.org/10.1016/j.cose.2023.103545. UCI lists 235,795 rows (134,850 legitimate, 100,945 phishing);
source label 1 = legitimate, 0 = phishing. Here y = 1 means phishing.
Only `URL` and `label` are used. All supplied features are ignored: several need page source, which is
unavailable offline, and some are derived in ways that could leak label information across splits.

## Cleaning
Require both columns and labels {0,1}. Drop missing/empty URLs. Canonicalize (lowercase scheme and host;
an empty path equals `/`; other paths, queries and fragments are kept exactly). Remove all rows of a URL with conflicting labels, then keep one row per canonical URL.

## Design
- Features: computed from the URL string (`features.py`). Two sets: full and host-only (leading www. removed).
- Models: prior-probability baseline, logistic regression (standardized), random forest (100 trees,
  min leaf 2), gradient boosting (scikit-learn defaults). No tuning. Scaling is fit on training folds only.
- Validation: 5-fold stratified random vs 5-fold StratifiedGroupKFold by registrable domain
  (bundled Public Suffix List, private suffixes included; IPs group by address).
- Seed 42 for splits, models and latency sampling. Threshold 0.5, fixed in advance.
- Metrics: accuracy, precision, recall, F1, FPR, ROC-AUC; mean and standard deviation across folds.
- Latency: median and p95 for one URL (feature extraction plus prediction), 200 URLs, first fold, one forest thread.
- Primary comparison: grouped vs random F1 and FPR, full features. Differences are descriptive;
  no significance test is planned (CV folds are not independent).

## Assumptions
Dataset labels are correct; registrable domain is a reasonable proxy for "same source".

## Limitations
- One dataset, collected in one period: no temporal or external validation.
- Grouping does not separate campaigns that span several domains, or shared hosting not on the suffix list.
- Class collection differences (scheme, www, paths) may inflate scores; see `artifact_audit.csv`.
- Class balance is unlike real traffic, so precision will not transfer.
- Scores are uncalibrated; attackers can adapt to lexical features.
- The dashboard model is chosen by grouped CV F1, so that F1 is optimistic for the chosen model.
- No claim of novelty: lexical URL classification and grouped validation are established practice.

## Fold checks (run stops on failure)
Both classes in every train and test set; no canonical URL shared; zero shared domains in grouped folds.
If a check fails, do not change the seed silently: record a protocol change first.

## Amendments: 1.0 to 1.1, made before observing any real result
1. Only a leading `scheme://` counts as a scheme (a `://` in a query had erased the hostname).
2. Canonicalization no longer strips trailing slashes from non-root paths.
3. Domain groups use punycode and normalized IP forms.
4. Fold checks above added; rows without a hostname are kept and counted.
5. H3 interpretation narrowed.

Also: a leading `www.` is ignored by hostname features in both feature sets; URL length still includes it.
Integer or hex IP spellings are not recognized as IPs.
