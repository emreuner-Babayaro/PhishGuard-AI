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


## 2026-12-30: Phase 7 fourth-corpus evaluation (retrospective)

The author obtained the Wangchuk dataset, inspected its schema and class counts, supplied Claude’s independent methodological critique, reviewed the audit, explicitly accepted the count-inferred label mapping, ran the evaluation in Windows, and supplied the complete result archive. ChatGPT assisted with protocol, software, tests, verification, manuscript and release packaging. The frozen primary comparison was set before target inference. The recorded run fit two models and evaluated six target policies plus 24 calibration evaluations; 64 synthetic tests passed on Windows. No raw URL rows or models are published. The prespecified policy’s external 26.37% FPR exceeds the 5% target at 60.42% recall. Both improvements and failures are reported.

The final output hashes, audit digest, available code and protocol hashes, five audit CSVs and confusion-derived metrics were checked against the supplied records. No original data or model bytes were supplied for independent hashing; no real experiment was rerun. See RESULTS_PHASE7.md. Phase 8 is planned for subsequent work, not executed; do not tune the Phase 7 primary result.


## 2026-12-30: Phase 8 retrospective replay and uncertainty

The author ran Phase 8 on Windows after all 74 software tests passed and original Phase 7 reference verification succeeded. The author accepted the count-inferred Wangchuk label mapping and retained the original primary policy and six configurations. The two recreated source-only fits, target metric checks, and 2,000 domain-cluster draws completed in 111.2 seconds. The manifest reports both model digests match, 24 calibration records and six target policy records verified, exact confusion-count agreement, and all draws valid. ChatGPT assisted with protocol, source, tests, aggregate verification, manuscript and release packaging. An optional Claude review prompt was prepared; no Phase 8 critique from Claude was supplied.

Six original CSV/JSON output hashes, source/protocol hashes, earlier manifests and Phase 7 audit were reconciled. The 30 bootstrap point estimates, five paired contrasts, 12 domain-summary count records and 24 prevalence calculations reconcile with the recorded aggregates. Original raw dataset bytes, private model binaries, row-level predictions, per-domain counts and bootstrap draws were not supplied for independent recomputation. Original PNG was transferred as WebP; the release chart was regenerated from verified CSV. See RESULTS_PHASE8.md. Phase 8 is retrospective, not another independent external validation. Future work is not performed.


## 2026-12-30 — Phase 9: chronological evaluation

The author acquired the pinned release metadata and ran the original audit; it failed because no legitimate rows were available in the calibration window. The revised audit retained both future test index hashes and passed before any training. The author ran the Windows 101-test suite and two-fit evaluation, then supplied the three original aggregate output folders. ChatGPT assisted protocol, code, testing, analysis and manuscript preparation. All 20 recorded output file hashes matched; only aggregate consistency, not an independent raw-data rerun, was checked. The primary FPR exceeded 5% in both periods, with recall below 50%. The paired temporal differences include zero. No Phase 10 analysis is claimed. See RESULTS_PHASE9.md.


## 2026-12-30 — Phase 10: fixed-seed sensitivity

The author ran 112 software tests and the ten-seed experiment on Windows, then supplied the original result archive. The aggregate files were written before a permission error at the directory rename; the author verified the manifest output hashes and renamed the existing partial folder without changing or rerunning the experiment. ChatGPT assisted protocol, code, tests, aggregate verification and manuscript preparation. All 9 output digests and Phase 9 reference/source/protocol hashes match the available records. The seed-42 replay, confusion-derived rates and seed summaries reconcile. None of the tested policies meets the external 5% cap for any tested seed-period combination; primary recall is below 50% on both periods. This is descriptive reuse of the known Phase 9 cohorts, not independent validation. The author has not claimed peer review.
