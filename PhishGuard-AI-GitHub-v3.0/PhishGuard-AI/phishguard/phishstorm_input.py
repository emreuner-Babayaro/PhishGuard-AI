"""Read the Aalto PhishStorm ZIP as offline text; do not fetch or repair URLs."""
import csv
import hashlib
import re
from pathlib import Path
from zipfile import ZipFile

ZIP_SHA256 = "14f9cc826544f7e416bd88d3d247c4a86f35600b661f33347d059ace7bf63949"
CSV_SHA256 = "f7229c4f5f105a74f5b72df71ed8154f9fca10b6535b488192434fd988c848d3"
LABELS = {"0": 0, "0.0": 0, "1": 1, "1.0": 1}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read_phishstorm(path, verify=True):
    archive = Path(path).read_bytes()
    if verify and sha(archive) != ZIP_SHA256:
        raise ValueError("ZIP hash differs from the prereviewed PhishStorm archive.")
    with ZipFile(path) as z:
        if z.namelist().count("urlset.csv") != 1:
            raise ValueError("Expected exactly one urlset.csv member.")
        raw = z.read("urlset.csv")
    if verify and sha(raw) != CSV_SHA256:
        raise ValueError("CSV hash differs from the prereviewed file.")
    # The supplied CSV does not decode as UTF-8 or Windows-1252.
    # Latin-1 preserves one character per byte, without replacement.
    lines = raw.decode("latin-1").split("\n")
    header = next(csv.reader([lines[0].rstrip("\r")], strict=True))
    if len(header) != 14 or header[0] != "domain" or header[-1] != "label":
        raise ValueError("Unexpected PhishStorm CSV header.")
    counts = {"physical_nonblank_lines": 0, "blank_lines": 0,
              "malformed_lines": 0, "invalid_label_lines": 0,
              "empty_or_control_url_lines": 0}
    by_class = {str(y): {"valid": 0, "explicit_scheme": 0, "excluded_empty_or_control": 0} for y in (0, 1)}
    rows = []
    for line in lines[1:]:
        if not line.strip():
            counts["blank_lines"] += 1
            continue
        counts["physical_nonblank_lines"] += 1
        try:
            fields = next(csv.reader([line.rstrip("\r")], strict=True))
        except (csv.Error, StopIteration):
            counts["malformed_lines"] += 1
            continue
        if len(fields) != len(header):
            counts["malformed_lines"] += 1
            continue
        if fields[-1] not in LABELS:
            counts["invalid_label_lines"] += 1
            continue
        y = LABELS[fields[-1]]
        url = fields[0]
        if not url.strip() or CONTROL.search(url):
            counts["empty_or_control_url_lines"] += 1
            by_class[str(y)]["excluded_empty_or_control"] += 1
            continue
        url = url.strip()
        # Preserve recorded form: no guessed scheme, no decoding or sanitizing.
        rows.append((url, y))
        by_class[str(y)]["valid"] += 1
        by_class[str(y)]["explicit_scheme"] += int(bool(SCHEME.match(url)))
    if set(y for _, y in rows) != {0, 1}:
        raise ValueError("Expected both label classes.")
    counts.update({"valid_input_rows": len(rows), "by_class": by_class,
                   "zip_sha256": sha(archive), "csv_sha256": sha(raw),
                   "encoding": "latin-1", "record_rule": "one nonblank LF-delimited physical line per candidate"})
    assert counts["physical_nonblank_lines"] == len(rows) + sum(counts[k] for k in ("malformed_lines", "invalid_label_lines", "empty_or_control_url_lines"))
    return rows, counts
