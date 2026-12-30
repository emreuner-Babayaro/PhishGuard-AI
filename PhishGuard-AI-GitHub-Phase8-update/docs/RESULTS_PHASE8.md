# Phase 8 — retrospective conditional domain-cluster uncertainty (December 30, 2026)

## Design and replay

[Original Phase 8 protocol](PROTOCOL_PHASE8.md). No new corpus, target training, threshold selection, or probability calibration. The author reconstructed two Phase 7 random forests on the same three-source training and calibration cohorts, verified the earlier audit, and applied the same original thresholds to 62,111 Wangchuk records in 19,181 domain groups. The target label mapping remains inferred from publisher class totals. The run reports 24 calibration and six target policy metric records verified; both recreated model SHA-256 values match the original recorded values. All confusion matrices are identical to Phase 7. The maximum absolute replay ROC-AUC/AP difference is 5.75e-7, below the prespecified 1e-6 tolerance. It does not prove row-level identity; original row predictions were not retained.

2,000 joint bootstrap draws (seed 80742) resample registrable domains with replacement, retaining all cluster rows and applying identical multiplicities to all six policies. All 2,000 valid. The 95% percentile intervals are conditional on these observed groups and reconstructed models, not coverage guarantees for future traffic or variation across fitting seeds.

## Primary result and paired contrast

| Outcome | Primary | 95% interval | Primary minus fixed .5 | 95% paired interval |
|---|---:|---:|---:|---:|
| FPR | 26.37% | 21.07–32.00% | −13.29 pp | −18.05 to −9.10 pp |
| Recall | 60.42% | 58.77–62.00% | −11.70 pp | −13.36 to −10.61 pp |
| F1 | 58.77% | 55.77–61.90% | −1.31 pp | −3.56 to +0.92 pp |
| Precision | 57.22% | 52.02–63.19% | +5.72 pp | +2.58 to +9.38 pp |
| Balanced accuracy | 67.02% | 64.14–69.74% | +0.79 pp | −1.39 to +3.23 pp |

Primary = host lexical + worst-source cap, fixed before Phase 7 scoring. All six lower FPR interval bounds exceed 5%. The threshold trade-off reduces false positives but also recall; F1 and balanced-accuracy difference intervals include zero. No significance or superiority claim.

## Domain weighting and hypothetical burdens

Primary legitimate FPR: URL-weighted 26.37% vs equal-domain 65.06% across 794 legitimate-containing domains. Primary phishing recall: URL-weighted 60.42% vs equal-domain 63.06% across 18,391 phishing-containing domains. 568 legitimate-containing domains have false positives and 6,841 phishing-containing domains have false negatives. Top 1% and 10% of legitimate-containing domains by FP account for 21.49% and 81.57% of FP, respectively; top 10% of phishing-containing domains by FN account for 44.81% of FN. No individual domain or URL is disclosed.

At 1% hypothetical prevalence, 10,000 URLs, and fixed observed class-conditional rates, the primary policy implies approximately 2,611 false positives, 40 missed phishing records and 2.26% alert precision, versus 3,926 false positives, 28 misses and 1.80% alert precision for the fixed .5 hostname comparator. Costs FP + k*FN for k=1,10,100 are arbitrary units, not real financial or operational costs. At 5% prevalence and k=100 the fixed comparator has lower hypothetical cost than the primary policy. No threshold is optimized or recommended using these scenarios.

## Artifact verification and limits

The Phase 8 manifest SHA-256 is da8879a881b83fbd27936f887ebcc74612f867e34f3c6bcaf587dd0a8a42f55b. All six uploaded original CSV/JSON output digests match it; Phase 8 source/protocol and Phase 6/7 manifest and Phase 7 audit hashes match available files. Six replay metric rows reconcile against Phase 7; the 30 interval point estimates and five paired differences reconcile with the replay and summary JSON, 12 domain rows reconcile with class/error counts, and 24 scenario calculations reconcile with the rates. Bootstrap bounds, domain-level mean rates and error concentration cannot be independently recomputed from aggregates. The original comparison PNG was uploaded as WebP; comparison_review.png is a derived figure from bootstrap_intervals.csv and is not claimed to match the original digest. The original manifest is preserved unchanged.

The author reported 74 passing synthetic software tests and a completed Windows run (111.2 s). No original datasets or model files were supplied for independent hashing, no independent real-data rerun, and no raw URL, per-domain count or per-record score artifacts published. Dependence beyond registrable domains, count-inferred labels, source/campaign overlap, single fit/split and known Phase 7 outcomes limit interpretation. No peer review or deployment readiness claimed. Future work remains planned.
