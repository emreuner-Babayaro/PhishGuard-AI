# Phase 7 — fourth-corpus evaluation (December 30, 2026)

## Prespecified design and data

Original protocol: [PROTOCOL_PHASE7.md](PROTOCOL_PHASE7.md).
Target: Wangchuk, T. (2026). *Phishing URL dataset* (Version 1) [Data set]. Mendeley Data. https://doi.org/10.17632/3jddhy2f6s.1. CC BY 4.0. Publisher totals: 94,919 legitimate and 54,807 phishing; the schema/class-count inspection found corresponding labels 0 and 1. This mapping is inferred, not an explicit label statement. The root-host check found 25 familiar root records mapped legitimate; it is not ground-truth validation.

Cleaning: 149,726 raw, 4 invalid, 21,592 duplicate rows removed, 128,130 cleaned. The overlap union removes 66,019 rows, leaving 62,111 test records (39,217 legitimate and 22,894 phishing; 19,181 distinct domain groups). Domain/canonical/loose overlap counts are not additive. The three original source corpora are used for fitting (344,319 rows) and source-only calibration (90,612 rows); all audited partitions eligible. Cross-source duplicate removal and group split were completed before inference. Two random forests use seed 42, 100 trees, min leaf 2, and equal nominal source/class fit weights. Host lexical + worst-source cap was prespecified using Phase 6 information and Claude's review.

## All target results

| Representation | Policy | Threshold | Recall | FPR | F1 | ROC-AUC | AP |
|---|---|---:|---:|---:|---:|---:|---:|
| normalized_full | fixed_0_5 | 0.5000 | 0.6797 | 0.6239 | 0.4946 | 0.6017 | 0.5201 |
| normalized_full | pooled_cap | 0.6273 | 0.6203 | 0.5301 | 0.4907 | 0.6017 | 0.5201 |
| normalized_full | worst_source_cap | 0.7396 | 0.5582 | 0.4348 | 0.4848 | 0.6017 | 0.5201 |
| host_lexical | fixed_0_5 | 0.5000 | 0.7212 | 0.3966 | 0.6009 | 0.7159 | 0.6200 |
| host_lexical | pooled_cap | 0.7107 | 0.6304 | 0.2824 | 0.5964 | 0.7159 | 0.6200 |
| host_lexical | worst_source_cap (primary) | 0.7461 | 0.6042 | 0.2637 | 0.5877 | 0.7159 | 0.6200 |

The primary policy's empirical pooled calibration FPR is 2.97%, with source-specific FPRs 2.11%, 4.88%, and 3.24%. External FPR is 26.37%, not at or below 5%; recall is 60.42%. Confusion counts: TN 28,874, FP 10,343, FN 9,062, TP 13,832. Relative to the fixed 0.5 hostname threshold, FPR decreases 13.29 percentage points and recall decreases 11.70 points (5,210 fewer false positives, 2,679 more false negatives). All six configurations fail the external cap. The highest observed F1 does not replace the prespecified primary outcome. No threshold was tuned on Wangchuk. This is not probability calibration.

## Evidence and limits

The author's original ZIP, SHA-256 f8b22aa4aab5d198ce27681cb1e14decf57633e447a673ccc6d2a89403870c30, contains 15 aggregate files. The 9 files in results_phase7 and 6 files in results_phase7_audit are preserved unchanged. All eight manifest-listed output digests match, as does the audit JSON digest. The five audit CSVs reconcile with the audit record; six target and 24 calibration rows reconcile with confusion counts and count-derived metrics. Source-code, protocol and prior-reference hashes match available source. ROC-AUC/AP are recorded, not independently recalculated from scores. No raw datasets or model binaries were supplied for independent hashing, and the real-data experiment was not independently rerun. Software tests assess fixtures, not real-world detection accuracy.

Wangchuk and URL-Phish report shared PhishTank sourcing. Domain and exact/loose URL disjointness does not remove all campaign, time or collection similarities. The retained legitimate test class is concentrated in 794 domain groups; domain-cluster uncertainty is not quantified. Count-inferred target label meaning, single split/seed and retrospective selection limit inference. No causality, fully independent temporal confirmation, operational safety or deployment readiness is claimed. The findings document an unsuccessful external FPR criterion.

Next: Phase 8 is planned, not performed. Examine domain-cluster uncertainty and decision costs without rewriting the Phase 7 outcome. The private manuscript is not distributed here.
