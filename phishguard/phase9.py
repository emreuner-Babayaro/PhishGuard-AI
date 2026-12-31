"""Phase 9 prep: acquire projected metadata and audit fixed chronological cohorts.

No scoring, fitting, URLs visited or HTML rendering. A later evaluation step
requires review of the complete audit and its exact SHA-256 digest.
"""
import argparse
import hashlib
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import phase5 as p5
from .data import artifact_audit, canonical
from .features import domain_group, parse
from .phishstorm import loose, plausible
from .phase9_download import acquire, EXPECTED, HEADER, REPO, TAG, SHA, digest

ROOT = Path(__file__).parents[1]
PROTOCOL = ROOT/"docs"/"PROTOCOL_PHASE9.md"
PHASE8_SHA = "da8879a881b83fbd27936f887ebcc74612f867e34f3c6bcaf587dd0a8a42f55b"
WINDOWS = (
    ("fit", "2024-07-01", "2025-03-01"),
    ("calibration", "2025-03-01", "2025-05-01"),
    ("early_test", "2025-05-01", "2025-09-01"),
    ("late_test", "2025-09-01", "2026-01-01"),
)
KEYS = ("domain", "key", "loose_key", "sample")
MIN_COVERAGE = 100
PRIMARY = "host_lexical"
CAP = .05


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def verify_phase8(reference):
    reference = Path(reference)
    manifest = reference/"manifest.json"
    if digest(manifest) != PHASE8_SHA:
        raise ValueError("Phase 8 manifest differs from original completed run.")
    m = read_json(manifest)
    expected = {"bootstrap_intervals.csv", "domain_summary.csv", "paired_contrasts.csv",
                "prevalence_scenarios.csv", "primary_result.json", "replay_metrics.csv", "comparison.png"}
    if set(m["outputs_sha256"]) != expected:
        raise ValueError("Unexpected Phase 8 output inventory.")
    verified = {}
    for name, sha in m["outputs_sha256"].items():
        if name == "comparison.png" and not (reference/name).exists():
            # Public release intentionally has a recreated plot; don't claim that original was checked.
            continue
        if digest(reference/name) != sha:
            raise ValueError(f"Phase 8 reference differs: {name}")
        verified[name] = sha
    for name, key in (("phishguard/phase8.py", "phase8_code_sha256"),
                      ("docs/PROTOCOL_PHASE8.md", "protocol_sha256")):
        if digest(ROOT/name) != m[key]:
            raise ValueError("Original Phase 8 code/protocol differs.")
    return {"manifest_sha256": PHASE8_SHA, "outputs_verified": verified,
            "original_plot_verified": "comparison.png" in verified}


def source_counts(raw):
    return {s: {c: int(((raw["split"] == s) & (raw["label"] == c)).sum())
                for c in labels} for s, labels in EXPECTED.items()}


def load_projection(directory):
    root = Path(directory)
    meta, manifest = root/"metadata.csv", root/"download_manifest.json"
    m = read_json(manifest)
    if (m.get("repo") != REPO or m.get("tag") != TAG or not SHA.fullmatch(m.get("revision", ""))
            or m.get("columns") != list(HEADER[1:]) or m.get("labels") != EXPECTED
            or m.get("embedded_urls_visited") is not False or m.get("html_selected") is not False
            or m.get("metadata_sha256") != digest(meta) or m.get("metadata_bytes") != meta.stat().st_size):
        raise ValueError("Official projection metadata, version or hash does not match.")
    raw = pd.read_csv(meta, encoding="utf-8", dtype=str, keep_default_na=False)
    if (list(raw.columns) != list(HEADER) or len(raw) != m["rows"]
            or len(raw) != sum(sum(v.values()) for v in EXPECTED.values())
            or source_counts(raw) != EXPECTED):
        raise ValueError("Projected CSV schema or class counts differ from official release.")
    return raw, m, digest(manifest)


def normalize_raw(raw):
    if set(raw["split"]) - set(EXPECTED) or set(raw["label"]) - {"benign", "phish"}:
        raise ValueError("Unrecognized source split or label.")
    if not raw.sha256.str.fullmatch(r"[0-9a-f]{64}").all():
        raise ValueError("Invalid sample identity in projection.")
    d = pd.DataFrame({"sample": raw.sha256, "url": raw.url.str.strip(),
                      "split": raw["split"], "y": raw.label.map({"benign": 0, "phish": 1}),
                      "date": raw.date, "row_id": np.arange(len(raw), dtype="int64")})
    dates = pd.to_datetime(d.date.where(d.date.str.fullmatch(r"\d{4}-\d{2}-\d{2}")), format="%Y-%m-%d", errors="coerce")
    bad_date = dates.isna()
    outside = (~bad_date) & ((dates < pd.Timestamp(WINDOWS[0][1])) | (dates >= pd.Timestamp(WINDOWS[-1][2])))
    # Strictly offline URL parsing. Only explicit HTTP(S) and plausible host strings accepted.
    valid_url = ((d.url != "") & ~raw.url.str.contains(r"[\x00-\x1f\x7f-\x9f]", regex=True)
                 & d.url.str.match(r"(?i)^https?://") & d.url.map(plausible))
    d["valid_date"] = ~bad_date
    d["in_date_range"] = ~bad_date & ~outside
    d["valid_url"] = valid_url
    d["month"] = dates.dt.strftime("%Y-%m").fillna("invalid_date")
    report = {"raw_rows": len(d), "invalid_date_rows": int(bad_date.sum()),
              "outside_documented_window_rows": int(outside.sum()),
              "invalid_url_rows": int((~valid_url).sum()),
              "date_min": dates.min().date().isoformat() if not bad_date.all() else None,
              "date_max": dates.max().date().isoformat() if not bad_date.all() else None,
              "duplicate_sample_id_rows": int(d["sample"].duplicated(keep=False).sum())}
    monthly = d.groupby(["month", "split", "y"], sort=True).size().reset_index(name="raw_rows")
    good = d.loc[d.in_date_range & d.valid_url, ["sample", "url", "split", "y", "date", "row_id", "month"]].copy()
    good["domain"] = good.url.map(domain_group)
    good["key"] = good.url.map(canonical)
    good["loose_key"] = good.url.map(loose)
    return good, report, monthly


def overlap(frame, references, keys=KEYS):
    return {k: frame[k].isin(references[k]).to_numpy() for k in keys}


def union_flags(flags, n):
    return np.logical_or.reduce(list(flags.values())) if flags else np.zeros(n, dtype=bool)


def clean_window(frame):
    """Only this window's labels participate; future labels never change earlier cohorts."""
    order = frame.sort_values(["date", "row_id"], kind="stable")
    conflict = np.zeros(len(order), dtype=bool)
    for key in ("key", "loose_key", "sample"):
        conflict |= order.groupby(key, sort=False).y.transform("nunique").to_numpy() > 1
    clean = order.loc[~conflict]
    for key in ("key", "loose_key", "sample"):
        clean = clean.drop_duplicates(key, keep="first")
    return clean, int(conflict.sum()), len(order)-int(conflict.sum())-len(clean)


def row_digest(d):
    return hashlib.sha256(np.asarray(d.row_id, dtype="<i8").tobytes()).hexdigest()


def build_plan(good, minimum=MIN_COVERAGE):
    roles, records, structures, overlaps = {}, [], [], []
    ref = good.iloc[0:0]
    early_raw = good.iloc[0:0]
    for role, start, stop in WINDOWS:
        frame = good.loc[(good.date >= start) & (good.date < stop)]
        flags = overlap(frame, ref)
        exclude = union_flags(flags, len(frame))
        # Both tests are unseen by fit/calibration. Later test additionally excludes
        # previously observed URL/sample keys (not domains) from early test.
        if role == "late_test":
            repeat = overlap(frame, early_raw, ("key", "loose_key", "sample"))
            previous = union_flags(repeat, len(frame))
        else:
            previous = np.zeros(len(frame), dtype=bool)
        retained, conflicts, duplicates = clean_window(frame.loc[~(exclude | previous)])
        records.append({"role": role, "start_inclusive": start, "end_exclusive": stop,
                        "valid_input_rows": len(frame), "development_overlap_rows_removed": int(exclude.sum()),
                        "earlier_test_key_rows_removed_additional": int((previous & ~exclude).sum()),
                        "conflicting_label_rows_removed": conflicts, "duplicate_rows_removed": duplicates,
                        "ordered_row_index_sha256": row_digest(retained), **p5.coverage(retained, minimum)})
        overlaps.append({"role": role, **{f"{k}_overlap_rows": int(v.sum()) for k, v in flags.items()},
                         "any_development_overlap_rows": int(exclude.sum()),
                         "early_test_key_overlap_rows": int(previous.sum())})
        if len(retained):
            for row in artifact_audit(retained).reset_index(names="class").to_dict("records"):
                structures.append({"role": role, **row})
        roles[role] = retained
        # A more conservative reference includes every valid earlier development row,
        # even those subsequently removed by within-window deduplication/conflicts.
        if role in ("fit", "calibration"):
            ref = pd.concat([ref, frame], ignore_index=True)
        elif role == "early_test":
            early_raw = frame
    for target in ("calibration", "early_test", "late_test"):
        sources = ("fit",) if target == "calibration" else ("fit", "calibration")
        for source in sources:
            a, b = roles[source], roles[target]
            if len(a) and len(b):
                if a.date.max() >= b.date.min() or any(set(a[k]) & set(b[k]) for k in KEYS):
                    raise ValueError("Temporal ordering or leakage gate failed.")
    if any(set(roles["early_test"][k]) & set(roles["late_test"][k]) for k in ("key", "loose_key", "sample")):
        raise ValueError("Repeated URL/sample key between test periods.")
    return roles, records, structures, overlaps


def run_audit(data_dir, out, reference):
    start = time.perf_counter()
    dest, tmp = p5.destination(out)
    previous = verify_phase8(reference)
    p5.log("1/4 previous Phase 8 aggregate reference verified", start)
    # Retain exact earlier implementation hashes + package versions.
    import sklearn
    import tldextract
    versions = {"sklearn": sklearn.__version__, "numpy": np.__version__,
                "pandas": pd.__version__, "tldextract": tldextract.__version__}
    if versions != p5.PINS:
        raise ValueError("Original numerical/library versions differ; do not change existing environment.")
    for name, expected in p5.PRIOR_CODE.items():
        if digest(ROOT/"phishguard"/name) != expected:
            raise ValueError(f"Earlier source changed: {name}")
    raw, m, m_sha = load_projection(data_dir)
    p5.log(f"2/4 projected source verified ({len(raw):,} raw records); indexing offline", start)
    good, cleaning, monthly = normalize_raw(raw)
    p5.log("3/4 constructing fixed chronological cohorts; checking disjoint domains and keys", start)
    roles, records, structure, overlaps = build_plan(good)
    per_period = []
    for role, frame in roles.items():
        for row in frame.groupby(["month", "split", "y"], sort=True).size().reset_index(name="retained_rows").to_dict("records"):
            per_period.append({"role": role, **row})
    shared_domains = len(set(roles["early_test"].domain) & set(roles["late_test"].domain))
    eligible = all(r["eligible"] for r in records) and cleaning["outside_documented_window_rows"] == 0
    p5.log("4/4 saving aggregate audit only (no fit or inference)", start)
    audit = {"phase": "9.0-prep", "scope": "retrospective single-corpus chronological study; not official benchmark",
             "release": {"repo": REPO, "tag": TAG, "revision": m["revision"], "source_counts": EXPECTED,
                         "download_manifest_sha256": m_sha, "metadata_sha256": m["metadata_sha256"]},
             "previous": previous, "python": platform.python_version(), "versions": versions,
             "protocol_sha256": digest(PROTOCOL), "audit_code_sha256": digest(__file__),
             "download_code_sha256": digest(ROOT/"phishguard"/"phase9_download.py"),
             "prior_code_sha256": p5.PRIOR_CODE, "windows": WINDOWS, "cleaning": cleaning,
             "cohorts": records, "overlap": overlaps, "structure_shares": structure,
             "early_late_shared_domain_count": shared_domains,
             "minimum_rows_and_domains_per_class": MIN_COVERAGE,
             "primary_representation": PRIMARY, "target_fpr": CAP, "eligible": eligible,
             "original_train_test_roles_preserved_as_audit_metadata_only": True,
             "training_run": False, "predictions_run": False, "embedded_urls_visited": False}
    tmp.mkdir(parents=True)
    for table, name in ((monthly, "monthly_raw.csv"), (pd.DataFrame(per_period), "monthly_retained.csv"),
                        (pd.DataFrame(records), "cohorts.csv"), (pd.DataFrame(overlaps), "overlap.csv"),
                        (pd.DataFrame(structure), "structure_shares.csv")):
        table.to_csv(tmp/name, index=False)
    audit["output_sha256"] = {p.name: digest(p) for p in sorted(tmp.glob("*.csv"))}
    p5.write_json(tmp/"audit.json", audit)
    tmp.rename(dest)
    print(f"Audit finished in {dest}. All partitions eligible: {eligible}. No training or predictions.", flush=True)
    print(f"Audit SHA-256: {digest(dest/'audit.json')}", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("acquire", help="Download only four projected metadata columns from pinned official dataset")
    a.add_argument("--data-dir", default="data/phreshphish")
    b = sub.add_parser("audit", help="Check temporal/class/domain eligibility; offline, no prediction")
    b.add_argument("--data-dir", default="data/phreshphish")
    b.add_argument("--out", default="results_phase9_audit")
    b.add_argument("--reference", default="results_phase8")
    args = p.parse_args()
    try:
        if args.command == "acquire":
            acquire(args.data_dir)
        else:
            run_audit(args.data_dir, args.out, args.reference)
    except Exception as exc:
        # Report the type rather than unexpected exception payloads that may contain private raw URLs.
        if isinstance(exc, (ValueError, OSError, KeyError)) and type(exc).__module__ == "builtins" and str(exc).startswith(("Official ", "Phase ", "Original ", "Provider ", "Projected ", "Unexpected ", "Invalid saved ", "Incomplete ", "Staged ", "No ", "Missing ", "Earlier ", "Repeated ", "Temporal ", "Required ", "Unknown ", "Expected ", "Projection ", "Invalid source ", "Invalid sample ", "Input ", "Existing ", "Empty ", "One ", "results_")):
            print(f"STOPPED: {exc}", file=sys.stderr)
        else:
            print(f"STOPPED: {type(exc).__name__}. Check release access, files and environment; do not bypass audit gates.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
