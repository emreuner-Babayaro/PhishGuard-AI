# PhishGuard AI Phase 5 — exploratory multi-source training

Draft 2026-12-29, after examining all three corpora in Phases 1–3B, before
running Phase 5. This is a new exploratory experiment, not an independent
confirmatory test or a claim of novel methodology. All earlier results,
protocols, and serialized models remain untouched.

## Research question

Does training on two different URL corpora provide more transferable
discrimination than training on either corpus alone? Compare two
previously defined representations (normalized_full and host_lexical).
The hypothesis is higher ROC-AUC and lower false-positive rate with
pooled training, but changes in phishing recall and F1 are essential
trade-offs. Report all comparisons and failures. No deployment or causal
claim, significance test, calibration, threshold search, or model selection
is proposed.

## Dataset provenance and isolation

Use the same exact PhiUSIIL, PhishStorm, and URL-Phish v2 files and pinned
Python libraries as the prior experiments. Verify SHA-256 for all three
inputs, prior source files, and report cleaning counts. Retain the earlier
canonical URL cleaning and label mapping (1 = phishing); group by the
same registrable domain implementation (unknown suffixes fall back to
the hostname; related infrastructure can still escape grouping). An additional loose URL key is
used for overlap checks only, not as a model feature.

For each of the three held-out sources independently:
1. Choose the other two original cleaned sources as training candidates.
2. Define one common test cohort by removing any held-out record whose
   domain, canonical key, or loose key occurs in either training candidate.
   This is symmetric across source pairs and happens before model fitting.
3. Remove all occurrences of cross-source canonical or loose duplicates
   from both training candidates, regardless of label agreement. Keep
   within-source loose duplicates that survived earlier canonical cleaning;
   allow domains in common between the two training sources.
4. Require at least 100 records AND 100 distinct domain groups in each
   class of each retained training source and held-out test cohort.
   Record counts, largest-domain shares, and excluded rows; if any fails,
   preserve the audit and stop before training.
5. Test every configuration on exactly this same held-out cohort. Assert
   zero domain/canonical/loose overlap between each retained training
   source and test, plus zero cross-training canonical/loose overlap.

Audit in a standalone command before model fitting. Recompute it and
require exact equality to the recorded audit before evaluation. No original
model is loaded; this is a separate training task.

## Model training and reporting

Two representations, three held-out sources, and three training
configurations per held-out source (source A, source B, A+B). Total 18
Random Forest fits: 100 trees, min_samples_leaf=2, random_state=42,
threshold 0.5. No tuning. Assign equal *nominal* sample-weight mass to each
source/class cell (the weights sum to the number of training records).
This applies to both single-source and pooled fits; each class receives
equal nominal total weight, each included corpus equal nominal total
weight. Scores are not calibrated probabilities and weighting changes the
training objective relative to Phase 3; compare the new configurations
with each other, not as directly controlled contrasts to earlier models.

Report counts, accuracy, precision, phishing recall, F1, FPR, ROC-AUC,
average precision, balanced accuracy, and confusion counts for every
configuration. For each representation and target, calculate pooled minus
each single-source baseline for F1, FPR, recall, ROC-AUC, average precision,
and balanced accuracy. Lower FPR is better; negative recall differences
indicate possible missed threats. Do not pick only a favorable comparison.

Different training-set sizes and class distributions, source heterogeneity,
and overlap exclusions can affect the result; this design does not isolate
training diversity from training set size. The three test corpora were
already inspected and may share campaign or collection artifacts despite
domain exclusion. Per-target FPR/recall and ranking metrics describe those
cohorts; precision and F1 depend on prevalence. A good result is not proof
of effectiveness in current traffic. A later prospective independent
corpus and operational review are needed.

## Outputs and workflow

Audit: results_phase5_audit/{audit.json,cohorts.csv}.
After audit review, run evaluation: results_phase5/{metrics.csv,
contrasts.csv,cohorts.csv,comparison.png,manifest.json}. No raw URLs,
per-record predictions, or new trained model binaries are exported.
Output directories are never overwritten. Preserve partial output on error.
ChatGPT drafted Phase 5 protocol and code with the author's direction.
