# PhishGuard AI

Research archive • Phases 1–13 • Consolidated release 14.0 (2026-12-30)

Repository: https://github.com/emreuner-Babayaro/PhishGuard-AI

This unpacked repository is a convenience copy of the original v14.0 archive. Preserve the original ZIP unchanged as the fixed historical research artifact.

## Archived release and citation

The original, unchanged v14.0 research archive was published on Zenodo on January 1, 2027.

- **Version-specific DOI:** [10.5281/zenodo.25854483](https://doi.org/10.5281/zenodo.25854483)
- **All-versions DOI:** [10.5281/zenodo.25854482](https://doi.org/10.5281/zenodo.25854482)
- **Archived file:** `PhishGuard-AI-GitHub-v14.0.zip`
- **SHA-256:** `8e8d5ca427e32f4df0815731812c7f9ef677018fa2f8aac3097386663333fa6b`
- **Zenodo-listed MD5:** `5125eedadd78d83ff970229383e534ee` (matches the local archive)

Recommended APA 7 citation:

Uner, E. (2027). *PhishGuard AI: Cross-dataset reliability of offline phishing URL classifiers* (Version 14.0) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.25854483

Cite the version-specific DOI for results from this fixed archive. The repository's root citation file reflects the Zenodo publication metadata. The frozen ZIP and its internal metadata have not been modified. The Zenodo archive uses a mixed-rights statement; the MIT software license applies within the scope described below for the current GitHub repository, not to the historical archive as a whole. The deposit is not a peer-reviewed publication or independent replication.

**Do offline phishing URL classifiers generalize across datasets while controlling false alarms?** This project investigates benchmark shortcuts, domain overlap, chronological separation, source-only threshold selection, and repeated errors. It is an independent research prototype, not a production security product or a peer-reviewed publication.

## Main result

The original domain-grouped PhiUSIIL Random Forest attained F1 = 0.9967. The frozen model subsequently flagged all 81,701 domain-disjoint PhishStorm URLs. After repeated robustness experiments, Phase 12A selected a hostname-only hybrid logistic regression candidate on development groups. Phase 12B refitted it and the hostname RF baseline on the original PhreshPhish training cohort, froze thresholds using October 2024 calibration, and evaluated both on a separately published, overlap-filtered corpus (17,393 URLs; 17,076 registrable domains).

| External metric | Host RF | Host hybrid LR |
|---|---:|---:|
| Recall | 62.54% | 80.39% |
| FPR | 6.28% | 23.45% |
| Precision | 74.38% | 49.99% |
| F1 | 67.95% | 61.65% |
| ROC-AUC | 0.8380 | 0.8735 |

The paired recall gain was 17.85 percentage points (conditional 95% domain-cluster interval 16.35–19.40); FPR increased 17.17 points (16.37–17.94). Net difference: 701 additional detected phishing records and 2,312 additional false alarms. **The prespecified joint success rule failed.** Both FPRs exceeded the 5% calibration target. AUC alone does not justify deployment.

![Frozen external comparison](results_phase12b_evaluate/comparison.png)

## Quick start: verify the published evidence (no installation required except Python)

From the repository root, run:

```cmd
python verify_release.py
```

This verifies the 19 Phase 12B/13 aggregate output hashes and three frozen manifest hashes, checks cohort consistency and recalculates confusion-derived metrics. It does not recreate AUC, bootstrap draws, model fitting or raw-cohort membership. Historical extracts have differing completeness; do not expect every original upstream manifest or real-data chain to be reconstructible from the public files alone.

## Research sequence

| Phase | Scope |
|---|---|
| 1 | Corrected PhiUSIIL random/grouped benchmark; original parsing version retained in history |
| 2 | Frozen model transfer to PhishStorm; ISCX attempt not scored |
| 3A/B | Representation sensitivity; URL-Phish external comparison |
| 4 | Local Streamlit research console |
| 5–6 | Matched single/pooled-source tests and source-only FPR caps |
| 7–8 | Wangchuk held-out corpus; conditional domain-cluster uncertainty and error burden |
| 9.0–9.2 | Failed chronological audit, pre-score amendment, frozen PhreshPhish temporal tests |
| 10 | Fixed ten-seed sensitivity |
| 11 / 11D / 11.2 | Failed replay preserved, calibration-only numeric diagnosis, serial repeatable retrospective error analysis |
| 12A v1.1 | Four fixed development candidates at matched URL FPR cap; selection thresholds never used for external scoring |
| 12B | Designated Zenodo corpus, schema inspection, overlap/class/structure audit, frozen evaluation |
| 13 | Aggregate-only synthesis; no new fitting or prediction |
| 14 | Consolidated manuscript preparation and research archive; no new experiment |

## Reproduction

The supplied code and protocols preserve historical design decisions and hash pins. For synthetic tests, use Python 3.12 and install the recorded experiment environment:

```cmd
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pytest -q
```

For the historical real-data workflows consult the respective `docs/PROTOCOL*.md` and README phase files. The original Windows runs used Python 3.12.10; exact environment versions are recorded in manifests. The public snapshot is not a turnkey real-data replay: raw corpora, private records, some original intermediate audits, model binaries, and row-level predictions are deliberately absent. Phase 12A v1.0, Phase 9.0, and Phase 11 v1.1 are historical records, not alternative routes to override blocked runs. Never relax integrity gates or reuse exposed test samples to tune the model. Source files and result bytes must retain their original line endings. The old dashboard requires local model artifacts and is not the final hybrid external classifier.

## Data sources

Acquire original versions from publishers under their respective terms. Treat URL strings as inert text and never visit dataset URLs.

- PhiUSIIL, Prasad & Chandra (2024): https://archive.ics.uci.edu/dataset/967
- PhishStorm, Marchal (2014): https://doi.org/10.24342/f49465b2-c68a-4182-9171-075f0ed797d5
- URL-Phish v2: https://doi.org/10.17632/65z9twcx3r.2
- Wangchuk dataset v1: https://doi.org/10.17632/3jddhy2f6s.1 (label mapping inferred from publisher counts and checked against known root hosts)
- PhreshPhish v1.0.1, revision `eca603e0ecd4f698f8d4d226c088659e72681239`: https://huggingface.co/datasets/phreshphish/phreshphish
- Yadav et al. (2026), Phishing and Legitimate Websites Dataset v1.0: https://doi.org/10.5281/zenodo.21379702 (v1.0 was designated and pinned before screening; v2 already existed but was not evaluated)

## Scientific scope and transparency

The project uses only offline URL strings for feature extraction. Source biases remain plausible: final test benign URLs have no non-root paths, versus 42.91% of phishing URLs. Hostname-only modeling does not eliminate dataset selection bias. Domain/key exclusions reduce known identity overlap but cannot exclude shared feeds, campaigns or content. The Zenodo release date does not prove chronological independence. Bootstrap intervals condition on the selected cohorts and fitted models; they do not quantify future population or refitting uncertainty. No external threshold tuning was performed.

Emre Üner executed and reported the local experiments. ChatGPT and Claude assisted protocol design, implementation, review, interpretation and documentation; AI-assisted reviews are not peer review. Author approval and venue-specific disclosure are required before manuscript submission. The manuscript is distributed privately, not included here. No university endorsement or academic acceptance is claimed.

## License and rights

The original software code at the repository root (including `phishguard/`, `app/`, `tests/`, and `verify_release.py`) is made available under the [MIT License](LICENSE), to the extent the project author holds the rights to license it. Third-party code and dependencies retain their respective licenses and notices.

This grant does not extend to third-party datasets, research manuscripts, research figures or aggregate results, or historical release archives merely because they are hosted in this repository. Those materials retain their respective terms. The original frozen v14.0 research archive and experimental records are unchanged. No raw URLs, model binaries or datasets are distributed in this package.

Please cite the research artifact using `CITATION.cff` and cite the original data sources. The citation request is not an additional condition of the MIT software license.
