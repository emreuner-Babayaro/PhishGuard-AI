# PhishGuard AI — Phase 3B: fixed-model evaluation on URL-Phish v2

Draft: December 29, 2026, after reviewing Phase 3A results and public
dataset metadata, before any URL-Phish file inspection or model prediction.
Phase 3A is exploratory because PhishStorm had already been evaluated.
Phase 3B is a new, prospectively specified dataset-wise evaluation, not
a claim of completely independent source provenance or chronological holdout.

## Source selection and limitations

URL-Phish v2, Dam Minh, L., & Tran Cong, H. (2026). *URL-Phish: A
feature-engineered dataset for phishing detection* (Version 2) [Data set].
Mendeley Data. https://doi.org/10.17632/65z9twcx3r.2
Official version: https://data.mendeley.com/datasets/65z9twcx3r/2
Published March 9, 2026, CC BY 4.0. The repository describes 116,600
URLs: 100,000 benign (0), 16,600 phishing (1), with raw URL and label
columns preserved. The phishing records reportedly originate from
PhishTank (Nov 2024–Sep 2025), benign records from trusted-domain
sources including ROR. The associated article documents version 1
(DOI 10.1016/j.dib.2025.112162); cite the specific version 2 data for counts.
Select this corpus based on documented raw URL availability and collection
metadata, not performance. The data file has not been inspected or scored
when this protocol was drafted; published counts/labels must be checked.
This choice is not a claim that the research question or benchmarking design
is novel; overlapping work on format shortcuts in cross-dataset URL detection
has been identified and must be discussed in the manuscript literature review.

Differences in source, time and class balance may persist. A later reported
phishing collection period does not prove temporal separation of all
records; PhishTank and other feeds may share campaigns. Domain exclusion does
not solve overlap across related campaign infrastructure. Do not open URLs,
download web content, use supplied feature columns, or publish raw URL lists.

## Fixed models and outcome comparisons

Freeze all four Random Forest models saved by the completed Phase 3A run
(full_original, normalized_full, host_original, host_lexical); verify their
SHA-256 hashes against the reviewed run, the exact training CSV and prior
PhishStorm ZIP hashes, code hashes, protocol hash and pinned library versions.
No new fitting, feature changes, calibration, threshold or model selection
after evaluation. Threshold 0.5. Host_lexical vs full_original is the
pre-specified primary descriptive contrast, identified following the
exploratory study; the other two models are reported as controls.
H1: host_lexical has lower FPR and higher ROC-AUC than full_original on
the primary cohort. H2: removing scheme/www-related measurements
(normalized_full) changes ranking relative to the original representation;
direction considered exploratory. Neither H1 nor H2 implies adequate
deployment performance. Always report recall and F1 along with FPR and
ROC-AUC; a false-alarm reduction with substantial recall loss is not a
successful operational improvement. No significance test or claims of
causality, calibration or deployment readiness.

## Audit before inference

The user must obtain the original version 2 CSV from the official repository.
Audit only: read UTF-8 (BOM permitted) as a strict CSV; locate unique URL
and label names case-insensitively; accept 0/1 or 0.0/1.0, no guessed labels.
Require exactly the published class counts prior to cleaning; discrepancies
stop the run for source review. Do not modify URL strings other than trimming
outer whitespace. Exclude empty, control-containing, or implausible host
records using the earlier Phase 2 plausibility criterion; remove conflicting
canonical keys then deduplicate as in earlier protocols. Track every count.
Hash the file and all frozen inputs. The raw file is not bundled.

Report exact canonical, loose and registrable-domain overlap separately
against both the original cleaned PhiUSIIL training set and the previously
evaluated cleaned PhishStorm records. The three fixed cohorts are:
- cleaned: every cleaned URL-Phish record;
- train_disjoint: exclude any domain, canonical or loose overlap with PhiUSIIL;
- both_disjoint (primary): exclude any such overlap with either prior corpus.
Use the same offline Public Suffix List and existing loose overlap definition.
Report class/row/domain counts, largest-domain shares and representation
statistics (explicit HTTPS, www, nonroot path) for each cohort.

Primary coverage rule, declared before seeing the downloaded data:
both classes must retain at least 100 rows and 100 distinct domain groups.
If this fails, stop before predictions; preserve the audit, report the
coverage problem and document any new protocol separately. Passing this
minimum does not guarantee representative data. The audit writes only
aggregates and hashes; it does not load a model or compute model predictions.

## Evaluation after reviewing audit

Recompute the audit and require exact equality to the saved audit (including
source hash, model/code hashes and cohort counts). Evaluate frozen models
on all three cohorts. Report accuracy, precision, recall, F1, FPR, ROC-AUC,
TP/FP/TN/FN, class and domain counts and largest-domain share. Any cohort
lacking a class has no classification metric summary; report counts only.
For the primary cohort, compare all models at the fixed threshold; report
all results, including null findings. Dataset-dependent F1 and precision
are not population estimates given class-prior differences.
No data or saved model is overwritten; results and audit occupy new folders.
Results are not evidence of operational security performance.
AI assistance: ChatGPT drafted this protocol and evaluation code;
the author reviews, executes and documents the experiment.
