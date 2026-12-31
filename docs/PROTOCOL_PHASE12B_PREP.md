# Phase 12B — acquisition and schema inspection only

Date: 2026-12-30. After the completed Phase 12A v1.1 screen, before any
Phase 12B external inference or threshold selection. The separate
pre-screening addendum is unchanged and pinned by SHA-256
daf912f3721dba5328fdfadcb74473962ad15be83d680b18aee7309ecbaf3665.
Phase 12A audit manifest SHA-256:
048cb2d104f0f452427c31df7c14d9ce69f453e453ddd246c8e1b97759361757.
Phase 12A completed screen manifest SHA-256:
b825751132fb8ff0b9e1e142b026d670625438d4e7d7a90354160e97fd6d22c5.
The source pin, verified aggregate artifacts and precise ranking rule
replay designate host_hybrid_lr and host_rf. No candidate replacement,
threshold reuse or refitting is performed here.

## Acquisition identity
Official record https://zenodo.org/records/21379702 ; exact version 1.0,
DOI 10.5281/zenodo.21379702, dated 2026-07-15, CC BY 4.0. Published counts:
60,000 URLs (31,641 phishing, 28,359 legitimate). The published artifact
is "Phishing dataset.zip" (approximately 1.8 GB), MD5
85937228498c1efffb2ee497389482a2. The newer release is not authorized.
The investigator downloads the archive from the fixed official record
and keeps it private. No active URLs are visited, resolved or executed.
MD5 is a publisher-identity check, not a security signature. Calculate
the archive SHA-256 locally in the same streaming pass, before schema
inspection; stop on MD5 mismatch, do not substitute another version.

Read ZIP central-directory metadata, with no archive extraction or
screenshot/HTML access. Aggregate known extension counts, and for up to
300 tabular members record numeric central-directory indices, extension,
sizes and CRC; no filenames or URL/domain values are exported. For
CSV/TSV inspect only a bounded first physical line as UTF-8 text.
Report recognized header identifiers from an explicit whitelist and
their zero-based positions. Unrecognized header cells are never printed.
Unsupported encoding, ambiguous delimiters, nested archives, other
formats and missing/ambiguous table headers require separate review;
do not assume any one candidate table has raw unmodified URLs or valid
labels. No raw data values, class labels, class counts or mappings are
inferred here. A recognized header is not evidence of a usable column.

Save aggregate inspection and manifest with the inspected archive
SHA-256, examined selection-reference hashes and code/protocol pin.
No models loaded, fit or evaluated. No URL table exported, no overlap
audit or external scoring at this stage. A later separate audited
protocol must fix the precise table/index/label mapping from verified
source evidence; hash table bytes, validate and deduplicate URLs, and
exclude overlaps against all historically examined corpora. The
eligibility, structure guard, fixed calibration-only thresholds,
paired domain-cluster uncertainty and success criteria in the
pre-screening addendum remain binding. If raw columns/provenance are
unavailable or the cohort is ineligible, stop without scoring.
