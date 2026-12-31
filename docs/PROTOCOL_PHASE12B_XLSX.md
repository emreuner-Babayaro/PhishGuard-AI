# Phase 12B — workbook schema and label-token profiling

Date 2026-12-30. After the unscored Phase 12B archive inventory. The
publisher described CSV, but the actual pinned archive contains two
.xlsx files and PNG screenshots. Preserve the prior inspection, Phase
12A result, and pre-screening addendum; do not alter their hashes.
Pinned archive SHA-256:
b7984b813b085395413025f00b78347595275012dfd012efbed4c474d41ff2dc.
Prior inspection JSON SHA-256:
7cf499d765d8953a152c2d7bf7fa1e9dbff7018edf402d5c3d007f86da42b549.

Verify exact archive hash and publisher MD5, then read only two workbook
members with central-directory indices 7074 and 7075, as pinned by their
sizes and CRC. Hash the actual workbook bytes. No file extraction,
screenshots, macros, formulas, links, external URL requests or rendering.
Use bounded, inert ZIP/XML parsing for OOXML; reject unsupported or
ambiguous relationships, declarations, encodings, duplicate paths/cells,
and excessive sizes. Read only workbook metadata, shared strings and
internal worksheets; formula cells are counted as formulas without
evaluation, and hyperlink target relationships are not opened. If full
URL text is absent or only available by following links, stop and review.
Do not infer URLs from numeric features or reconstruct missing URLs.

Enumerate sheets in workbook order. Report only numeric indices, sheet
visibility, a fixed whitelist of filename/sheet class-word hints, physical
and nonempty row counts, first nonempty row as provisional header (do not
assume it is correct), recognized header identifiers and column positions.
For recognized URL candidates, count text with explicit HTTP(S) scheme and
a parsed hostname, other text, blanks, formulas, nontext or unsupported
cells; this is NOT complete URL validation. For recognized label candidates,
count only a fixed whitelist of literal numeric/boolean/class tokens in
normalized form, grouping unknown values without displaying them. Header
labels are not class mapping; a file/sheet class-word hint is not proof of
a record's label. Actual class-source mapping, column identity,
provenance, label conflicts, row counts versus published counts, and
usable URL identity still require review and an explicit frozen mapping
before external audit. Never print or export raw URL values, unknown
arbitrary cell values, internal workbook paths or hyperlink targets.
No model code is invoked for fitting or predictions.

Save workbook_inspection.json and manifest.json in a separately named
immutable output directory; record hash and no-scoring flags. The next
stage must use the exact workbook and table hashes and reviewed class
mapping, exclude all prior exposed domain/URL identities, and apply the
pre-screening addendum's minimum class/domain counts, structure guard,
fixed operating threshold and paired domain-cluster inference. If schema,
class source or valid URL availability is ambiguous, stop unscored.
