"""Inspect the candidate Phase 7 CSV offline. Never display URL data or predict."""
import argparse
import csv
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

LABEL_HEADERS = {"label", "class", "target", "status", "type", "category",
                 "is_phishing", "phishing", "result", "labels", "classification"}
URL_HEADERS = {"url", "urls", "link", "uri", "website", "address", "raw_url"}
KNOWN_LABELS = {"0", "1", "0.0", "1.0", "-1", "2", "true", "false",
                "legitimate", "legit", "benign", "phishing", "phish",
                "malicious", "good", "bad", "safe", "unsafe", "normal", "ham"}


def safe_header(value):
    value = value.strip()
    return value if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_ -]{0,59}", value) else "[unrecognized header]"


def normalize(value):
    return re.sub(r"[ -]+", "_", value.strip().casefold())


def inspect(path):
    path = Path(path)
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    rows = 0
    malformed = 0
    counts = {}
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        header = next(reader, None)
        if not header:
            raise ValueError("Empty CSV.")
        norm = [normalize(c) for c in header]
        url_candidates = [i for i, v in enumerate(norm) if v in URL_HEADERS]
        label_candidates = [i for i, v in enumerate(norm) if v in LABEL_HEADERS]
        counts = {i: Counter() for i in label_candidates}
        for fields in reader:
            rows += 1
            if len(fields) != len(header):
                malformed += 1
                continue
            for i in label_candidates:
                val = fields[i].strip().casefold()
                counts[i][val if val in KNOWN_LABELS else ("[missing]" if not val else "[other]")] += 1
    return {
        "sha256": digest,
        "bytes": path.stat().st_size,
        "header": [{"index": i, "name": safe_header(c)} for i, c in enumerate(header)],
        "url_column_candidates": url_candidates,
        "label_column_candidates": label_candidates,
        "rows": rows,
        "malformed_records": malformed,
        "candidate_label_counts": [{"index": i, "name": safe_header(header[i]),
                                    "counts": dict(sorted(counts[i].items()))}
                                   for i in label_candidates],
        "published_rows": 149726,
        "published_legitimate": 94919,
        "published_phishing": 54807,
        "predictions_run": False,
        "training_run": False,
        "note": "Counts alone do not establish label meaning. Confirm source documentation before evaluation."
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data", required=True)
    args = p.parse_args()
    try:
        print(json.dumps(inspect(args.data), indent=2, ensure_ascii=True))
    except (OSError, ValueError, csv.Error) as exc:
        print("STOPPED: input could not be inspected as a strict UTF-8 CSV. "
              "Check file location, encoding and format; no data values printed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
