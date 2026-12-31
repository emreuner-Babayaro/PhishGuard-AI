# Phase 7 — Fourth-corpus external generalization, v7.0 (2026-12-30)

Protocol set after review of earlier Phases 1–6, the candidate's official
metadata and aggregate schema/class counts, and Claude's methodological
critique. No Wangchuk prediction or Phase 7 fit has been performed. This is
a prespecified evaluation on a newly inspected retrospective corpus, not
a claim of an independent temporal, feed, campaign, or deployment test.

## Sources and label convention

Target: Wangchuk, T. (2026). *Phishing URL dataset* (Version 1) [Data set].
Mendeley Data. https://doi.org/10.17632/3jddhy2f6s.1
Published January 9, 2026, CC BY 4.0, Common Crawl CC-MAIN-2024-33 and
PhishTank. Official file dataset2.csv, 149,726 records: 94,919 legitimate,
54,807 phishing. The inspected byte hash is
fccce1a99282b3cd8a1fe08fa83350fe44f7afc4c8889a6d0a94ef9c4d7897e3.
Inspected columns URL and Label, labels 0: 94,919; 1: 54,807; 0 malformed
records. The unequal class counts uniquely support the interpretation
0 = legitimate, 1 = phishing; this is a count-based inference from the
publisher's class totals, not a separately documented label statement.
Do not silently reverse the interpretation. If contradictory source
documentation is identified, stop and record an amendment before inference.
Source training data:
- PhiUSIIL: source 1 legitimate, 0 phishing; its original validate()
  function inverts to internal y = 1 for phishing. UCI:
  https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- PhishStorm: source 0 legitimate, 1 phishing; original adapter retains it.
  https://doi.org/10.24342/f49465b2-c68a-4182-9171-075f0ed797d5
- URL-Phish v2: source 0 legitimate, 1 phishing; original adapter retains it.
  https://data.mendeley.com/datasets/65z9twcx3r/2
  URL-Phish and Wangchuk both report PhishTank sourcing. Other prior
  corpora may share collection feeds, domain campaigns or infrastructure.

Verify original Phase 5/6 source and protocol hashes and Phase 6 manifest,
three training input hashes, target hash, pinned dependency versions.
Record raw/parsed and cleaned counts per source class, label convention and
source of the interpretation. Offline sanity check known public home-page
hosts, only exact host (with optional www), with empty/root path and no
query, fragment, userinfo or explicit port. Fixed list: google.com,
microsoft.com, apple.com, wikipedia.org, github.com, amazon.com, bbc.com,
nytimes.com, nasa.gov, harvard.edu. Report labels and counts, including
absences, without visiting, resolving, relabeling or exporting raw URLs.
Popular root hosts are illustrative sanity checks, not proof of safety,
label correctness, or a basis for selecting a new mapping. Review
discordant checks and uncertainty before author authorizes inference.

## Cohorts and pre-inference audit

Use prior cleaning exactly (target uses same strict URL/label cleaning
rules as URL-Phish, but correct documented class totals). Exclude
canonical/loose duplicate keys across all three original cleaned training
sources, dropping all copies even where labels agree. Do not use target
to remove or select training rows. Shared training-source domains may
remain. Use one seed-42 GroupShuffleSplit by registrable domain (20%
groups) on the retained pooled sources. Remove calibration rows with
residual domain, canonical or loose overlap with fit. The sole primary
target cohort is the portion of cleaned Wangchuk that has no domain,
canonical or loose-key match with the union of *all three original cleaned
sources*, including rows subsequently excluded from fit/calibration. This
is stronger than requiring no overlap with fit/calibration alone.
Require at least 100 rows and 100 distinct domain groups per class in
each fit/calibration source and primary target. Audit and report exclusions,
domain concentration, class counts, and structural trait shares (explicit
HTTPS, www prefix, non-root path) across all four cleaned corpora, fit/cal
partitions and primary target. Do not infer missing scheme or visit URLs.
If any required partition is ineligible, stop; no performance-dependent
fallback. A structural difference does not establish a causal shortcut.
The audit's hashes, aggregate reports and ordered partition-index digests
must be retained; the later evaluation must recompute the audit and verify
agreement before training. No model fit or scoring in the audit.

## Prespecified primary outcome and all comparisons

Primary configuration: prespecify **host_lexical + worst_source_cap**,
chosen on the basis of the prior Phase 6 findings and Claude's review,
not Wangchuk scores. Primary estimand: external false-positive rate at the
source-only worst-source empirical 5% FPR cap, paired with phishing recall
on the identical primary domain/URL-disjoint target cohort. State whether
observed FPR is <= 5%; report both false alarms and missed phishing.
Compare its recall and FPR to the same representation's fixed 0.5
baseline; report five other configurations as secondary descriptive
comparisons, never select a winner from the six then call it primary.

Two Random Forest fits (normalized_full and host_lexical), 100 trees,
min_samples_leaf=2, seed 42. Equal nominal source/class weighting on
fit only (Phase 5 rule). For each fit, three fixed policies: fixed 0.5,
pooled empirical 5% FPR cap and worst-source cap (maximum of individual
source thresholds) across all three calibration sources, using Phase 6
strict tie policy. Derive and record thresholds and freeze both models
before any target prediction. Scores are uncalibrated; no tuning or
re-selection based on target labels, properties or results.
Report all six target configurations with confusion counts, recall, FPR,
precision, F1, accuracy, balanced accuracy, ROC-AUC and average precision.
Include pooled and per-source calibration figures. Analyze ranking and
recall/FPR trade-offs descriptively; no significance, deployment, fully
independent benchmark, or accuracy guarantees. Assess shared upstream
feed and class prevalence limitations. No raw URL rows or model binaries
in the public repository. The target has no verified collection-time
separation from all sources.

## Design decisions and limitations

The source and primary policy were chosen before target inference; design
uses earlier results and label counts/format inspection, not blind source
selection. Choice of source-only configuration and six comparisons is
fixed. The label mapping for Wangchuk relies on official unequal counts.
Protocol drafted with ChatGPT assistance and revised after user's
Claude review; all actual experiments must be performed and reviewed.
