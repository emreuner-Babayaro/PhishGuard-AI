# External validation protocol (external-1.0, 2026-12-29)
Written after the v1.0/v1.1 experiments and before any ISCX-URL2016 evaluation.

## Data and terms
ISCX-URL2016, Canadian Institute for Cybersecurity: https://www.unb.ca/cic/datasets/url-2016.html
CIC states its datasets may be redistributed with citation of the dataset and paper
(https://www.unb.ca/cic/datasets/index.html). Cite: Mamun et al. (2016), "Detecting Malicious URLs Using
Lexical Analysis", Network and System Security, Springer, pp. 467-482.
Per the dataset page: benign URLs (over 35,300) were crawled from Alexa top sites, with duplicate and
domain-only URLs removed, then filtered with VirusTotal; phishing URLs (about 10,000) came from OpenPhish.
Only benign and phishing are used. File names, format and raw URL availability were NOT verified when this
was written: record them here, with SHA-256, after download and before running.

## Frozen model
The v1.1 `results/model.joblib`, which must be the Random Forest; threshold 0.5. No retraining, tuning,
recalibration or feature change. The run checks protocol version, training file hash and library version.

## Cleaning and subsets
v1.1 canonicalization. Remove conflicting-label URLs, then duplicates.
- cleaned: all remaining rows, including any that overlap training data (counted and reported).
- domain_disjoint: rows whose registrable domain is absent from the cleaned PhiUSIIL data (all of which
  trained the final model).

## Measures
Accuracy, precision, recall, F1, FPR, ROC-AUC, confusion matrix (phishing = positive); rows, domains and
largest-domain share per class; URL structure shares and feature means/medians for both datasets.

## Hypotheses (untested)
E1: performance is lower than v1.1 domain-grouped cross-validation.
E2: FPR is higher, because ISCX benign URLs exclude domain-only URLs and may differ structurally from
PhiUSIIL legitimate URLs.

## Interpretation and limitations
- A performance drop does not identify its cause; structural differences are descriptive associations.
- ISCX dates from 2016, so this is a different source, not a test on future data.
- Sources differ by class (crawl vs. feed). Labels are not re-verified; URLs are never visited.
- Precision and F1 depend on class balance, which differs from PhiUSIIL and real traffic.
- Many URLs per domain mean rows are not independent; the domain-disjoint subset may be small or skewed.
- Report results whatever they are. Any change after seeing them is exploratory and must be labelled so.
