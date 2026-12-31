# Release 14.0 — Phases 1–13 consolidated evidence

Prepared December 30, 2026. Publication-preparation release, not an additional model experiment.

- Retains Phases 1–13 implementation and protocol records, including the pre-scoring amendments, stopped Phase 9.0 and Phase 11 replay history, and later serial diagnostic.
- Adds Phase 11.2, Phase 12A v1.1, Phase 12B and Phase 13 aggregate results to the consolidated research snapshot.
- Adds a dependency declaration covering the metadata downloader and sparse feature/model modules.
- Adds a standalone aggregate integrity script, verified against the exact Phase 12B and Phase 13 archives supplied by the investigator: 19/19 output hashes, 3/3 manifest hashes, confusion-derived rates and final decision.
- Linux synthetic test check of the consolidated experiment source: 204 tests and 8 subtests passed (the historical real-data runs were on Windows). This does not replay real data.
- Phase 12B reported recall 80.39% versus 62.54%, but FPR 23.45% versus 6.28%; the prespecified joint success criterion failed. No threshold was retuned.
- Some historical public extracts omit original raw images or audits; use the investigator's private original project and exact inputs for a real-data replay. Do not alter integrity gates.
- AI-assisted development/review is disclosed; no academic review, acceptance, publication or independent reproduction is claimed. The manuscript is a separate private artifact.

## Before publishing

Review all files and author attribution. Confirm the intended software license and any venue preprint policy. Upload the supplied clean snapshot, not a local experimental folder that contains raw datasets, private URLs, or model objects. Keep previous research commits and the full private experimental archive. The package contains no manuscript.
