# Development and research log

## 2026-12-29: initial implementation
- AI assistance: Claude (Anthropic) drafted the protocol, code, tests and documentation at the author's request.
- Author-specified: title, stack, dataset, models, metrics, offline constraint.
- Proposed by Claude, for the author to review: cleaning rules, features, host-only sensitivity test,
  hyperparameters, seed, threshold, model selection rule.
- Verified at that time: 6 unit tests passed (synthetic fixtures); Streamlit server starts.
- NOT done: no experiment on PhiUSIIL (dataset host unreachable from the build environment). No findings.
- Dataset facts were taken from the UCI page; the introductory paper was not read.

## 2026-12-29: pre-experiment review (AI-assisted, requested by the author)
- Found and fixed the three URL handling bugs listed in protocol amendments 1 to 3.
- Added fold checks, progress output, Windows instructions, dependency lock and more tests.
- Changed protocol to 1.1 before any real result was observed. No real experiment has been run.

## 2026-12-29: Phase 2 tooling (AI-assisted, requested by the author)
- Author reports completing v1.0 and v1.1 experiments and a preliminary manuscript; those outputs were not
  shared with or checked by the AI.
- Added external protocol, evaluator, tests and dashboard tab. No external evaluation has been run.

## Entry template
Date / what I did myself / what AI did / command run / data SHA-256 / what I observed / decision and why.
Record any protocol change here, especially one made after seeing results.

## Verified findings
None yet.

## 2026-12-29: completed experiments and console verification (retrospective entry)

The entries above describe earlier development states and are not current claims of missing results. The author executed the corrected v1.1 benchmark (80 fits), the PhishStorm external evaluation, Phase 3A (20 grouped CV fits and refits), and Phase 3B audit and frozen inference on URL-Phish. Earlier v1.0 results are historical; the corrected v1.1 results are the benchmark reported here. The author shared real aggregate files and manifests for AI-assisted consistency checks, interpretation, and manuscript drafting. The ISCX pathway did not produce a reported result. Phase 3A was exploratory following Phase 2; Phase 3B evaluated four unchanged frozen models and reports the full outcome set. See the individual protocols and result manifests rather than treating this retrospective note as independent preregistration.

The author ran 31 tests successfully on Windows and demonstrated four real model scores in the local dashboard using a reserved example domain. ChatGPT drafted the console, additional tests, documentation and this public archive. This package retains original reviewed aggregate bytes, excludes raw datasets and model binaries, and makes only a display spacing and missing-model notice adjustment to the new dashboard.

## 2026-12-29: Phase 5 multi-source training and Phase 6 threshold calibration (retrospective)

The author ran the standalone audits, confirmed coverage, executed the real experiments in Windows, and supplied result manifests and aggregate outputs. Phase 5 completed 18 fits; Phase 6 completed six fits and 18 threshold policy comparisons. ChatGPT assisted with the protocols, code, tests, analysis and update of the private manuscript. No new raw source or binary is published. Phase 5 and Phase 6 tests passed (39 and 47 total) in the development environment; the author's real runs are documented separately.

Phase 5: pooled training improved F1 in 10/12 comparisons but recall in only 5/12. Phase 6: all 12 individual-source calibration FPRs satisfy the per-source 5% cap; only 3/6 external evaluations satisfy 5%, with recall falling in each strict-policy comparison. These results are exploratory; do not claim prospective external validation or operational performance. The available CSVs and threshold records match manifest digests. The original charts were transferred as WebP, so the included comparison_review.png files were newly generated from those exact CSVs. Separate pre-fit audit JSON files were not supplied for public packaging; the evaluation manifests retain audit content and the original audit digests. See RESULTS_PHASE5_6.md. Phase 7 has not begun.
