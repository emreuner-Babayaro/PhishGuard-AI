"""Phase 9.1: pre-inference amendment. Preserve original audit and exact tests.

Re-audit the chronological development windows using the unchanged projection.
No model fitting, inference, URL requests or raw record exports.
"""
import argparse
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import phase9 as p9
from . import phase5 as p5
from .data import artifact_audit
from .phase9_download import digest

ROOT = Path(__file__).parents[1]
PROTOCOL = ROOT / "docs" / "PROTOCOL_PHASE9_1.md"
ORIGINAL_SHA = "9c64c14153983db4e7076d95460070c40ab4e2fae755fd570ed77784bb777be9"
REVISION = "eca603e0ecd4f698f8d4d226c088659e72681239"
WINDOWS = (
    ("fit", "2024-07-01", "2024-10-01"),
    ("calibration", "2024-10-01", "2024-11-01"),
    *p9.WINDOWS[2:],
)
GAP = ("2024-11-01", "2025-05-01")
OCTOBER_COUNTS = {0: 14874, 1: 24212}
EXPECTED_TESTS = {
    "early_test": ("4b84e8ab6ac3902eb69eefd90adefe442700f784fec0cb0504119d0d6490e64c", 55357),
    "late_test": ("1ae0f8052b0cf0fd7bcbc55a56a5f6523ec820d53004165c70816958542469c2", 95047),
}
CSV_FILES = {"monthly_raw.csv", "monthly_retained.csv", "cohorts.csv",
             "overlap.csv", "structure_shares.csv"}


def verify_original(path):
    root = Path(path)
    if digest(root / "audit.json") != ORIGINAL_SHA:
        raise ValueError("Original Phase 9.0 audit hash differs; preserve the exact supplied audit.")
    audit = p9.read_json(root / "audit.json")
    if (audit["phase"] != "9.0-prep" or audit["eligible"] is not False
            or audit["training_run"] is not False or audit["predictions_run"] is not False):
        raise ValueError("Expected ineligible pre-inference Phase 9.0 audit.")
    if set(audit["output_sha256"]) != CSV_FILES:
        raise ValueError("Unexpected original aggregate inventory.")
    for name, expected in audit["output_sha256"].items():
        if digest(root / name) != expected:
            raise ValueError("Original aggregate file changed: " + name)
    for name, expected in (
        ("phishguard/phase9.py", audit["audit_code_sha256"]),
        ("docs/PROTOCOL_PHASE9.md", audit["protocol_sha256"]),
        ("phishguard/phase9_download.py", audit["download_code_sha256"]),
    ):
        if digest(ROOT / name) != expected:
            raise ValueError("Original Phase 9.0 implementation changed: " + name)
    original = {r["role"]: r for r in audit["cohorts"]}
    if (original["calibration"]["benign_rows"] != 0
            or original["calibration"]["eligible"] is not False
            or original["calibration"]["phishing_rows"] != 4607):
        raise ValueError("Original calibration failure differs from supplied evidence.")
    for role, (sha, n) in EXPECTED_TESTS.items():
        if (original[role]["ordered_row_index_sha256"] != sha
                or original[role]["rows"] != n
                or original[role]["eligible"] is not True):
            raise ValueError("Original test cohort identity differs.")
    return audit


def development_cohorts(good, minimum=p9.MIN_COVERAGE):
    """Use only July-Sept fit and October calibration; gap cannot enter either."""
    roles, records, structures, overlaps = {}, [], [], []
    ref = good.iloc[0:0]
    for role, start, stop in WINDOWS[:2]:
        frame = good.loc[(good.date >= start) & (good.date < stop)]
        flags = p9.overlap(frame, ref)
        exclude = p9.union_flags(flags, len(frame))
        retained, conflicts, duplicates = p9.clean_window(frame.loc[~exclude])
        records.append({"role": role, "start_inclusive": start, "end_exclusive": stop,
                        "valid_input_rows": len(frame),
                        "development_overlap_rows_removed": int(exclude.sum()),
                        "earlier_test_key_rows_removed_additional": 0,
                        "conflicting_label_rows_removed": conflicts,
                        "duplicate_rows_removed": duplicates,
                        "ordered_row_index_sha256": p9.row_digest(retained),
                        **p5.coverage(retained, minimum)})
        overlaps.append({"role": role, **{f"{k}_overlap_rows": int(v.sum()) for k, v in flags.items()},
                         "any_development_overlap_rows": int(exclude.sum()),
                         "early_test_key_overlap_rows": 0})
        if len(retained):
            for row in artifact_audit(retained).reset_index(names="class").to_dict("records"):
                structures.append({"role": role, **row})
        roles[role] = retained
        # Use every valid raw fit row as the calibration exclusion reference.
        if role == "fit":
            ref = frame
    return roles, records, structures, overlaps


def build_revision(good, minimum=p9.MIN_COVERAGE):
    # Reconstruct the failed original audit once. Preserve both test frames,
    # rather than allowing a smaller development set to alter test composition.
    original_roles, original_records, original_structure, original_overlaps = p9.build_plan(good, minimum)
    roles, records, structures, overlaps = development_cohorts(good, minimum)
    for role in ("early_test", "late_test"):
        roles[role] = original_roles[role]
        records.extend(r for r in original_records if r["role"] == role)
        structures.extend(r for r in original_structure if r["role"] == role)
        overlaps.extend(r for r in original_overlaps if r["role"] == role)
    for target in ("calibration", "early_test", "late_test"):
        sources = ("fit",) if target == "calibration" else ("fit", "calibration")
        for source in sources:
            a, b = roles[source], roles[target]
            if len(a) and len(b):
                if a.date.max() >= b.date.min() or any(set(a[k]) & set(b[k]) for k in p9.KEYS):
                    raise ValueError("Revised temporal ordering or development overlap gate failed.")
    gap = good.loc[(good.date >= GAP[0]) & (good.date < GAP[1])]
    for role, frame in roles.items():
        if set(gap.row_id) & set(frame.row_id):
            raise ValueError("Unused gap entered a model or evaluation cohort.")
        if role in ("early_test", "late_test"):
            if any(set(gap[k]) & set(frame[k]) for k in p9.KEYS):
                raise ValueError("Frozen test overlaps gap exclusion reference.")
    return roles, records, structures, overlaps, original_records, original_structure, original_overlaps, gap


def run_audit(data_dir, out, reference, original_path):
    start = time.perf_counter()
    dest, tmp = p5.destination(out)
    old = verify_original(original_path)
    previous = p9.verify_phase8(reference)
    if previous != old["previous"]:
        raise ValueError("Phase 8 reference status differs from the original audit.")
    import sklearn
    import tldextract
    versions = {"sklearn": sklearn.__version__, "numpy": np.__version__,
                "pandas": pd.__version__, "tldextract": tldextract.__version__}
    if versions != p5.PINS or versions != old["versions"]:
        raise ValueError("Original numerical/library versions differ.")
    for name, expected in p5.PRIOR_CODE.items():
        if digest(ROOT / "phishguard" / name) != expected:
            raise ValueError("Earlier source changed: " + name)
    p5.log("1/5 verified Phase 8 and original failed Phase 9.0 audit", start)
    raw, m, m_sha = p9.load_projection(data_dir)
    release = old["release"]
    if (m_sha != release["download_manifest_sha256"] or m["metadata_sha256"] != release["metadata_sha256"]
            or m["revision"] != REVISION or m["revision"] != release["revision"]):
        raise ValueError("Projection differs from the original audited release.")
    p5.log("2/5 unchanged source verified; indexing offline", start)
    good, cleaning, monthly = p9.normalize_raw(raw)
    # Confirm observed class-coverage rationale directly, not from model results.
    total = monthly.groupby(["month", "y"])["raw_rows"].sum()
    for month in ("2025-03", "2025-04"):
        if total.get((month, 0), 0) != 0:
            raise ValueError("Original calibration absence not reproduced.")
    if any(total.get(("2024-10", label), 0) != n for label, n in OCTOBER_COUNTS.items()):
        raise ValueError("October class totals differ from supplied audit.")
    p5.log("3/5 replaying original audit, preserving exact test cohorts", start)
    roles, records, structure, overlaps, original_records, original_structure, original_overlaps, gap = build_revision(good)
    if (cleaning != old["cleaning"] or original_records != old["cohorts"]
            or original_structure != old["structure_shares"] or original_overlaps != old["overlap"]):
        raise ValueError("Original cohort/cleaning aggregates not reproduced; review before proceeding.")
    idx = {r["role"]: r for r in records}
    for role, (sha, n) in EXPECTED_TESTS.items():
        if (idx[role]["ordered_row_index_sha256"], idx[role]["rows"]) != (sha, n):
            raise ValueError("Frozen test-cohort digest mismatch.")
    shared = len(set(roles["early_test"].domain) & set(roles["late_test"].domain))
    if shared != old["early_late_shared_domain_count"]:
        raise ValueError("Frozen test-domain overlap differs.")
    p5.log("4/5 audited revised fit/calibration; original tests unchanged", start)
    raw_gap = raw.loc[(raw.date >= GAP[0]) & (raw.date < GAP[1])]
    gap_record = {"start_inclusive": GAP[0], "end_exclusive": GAP[1],
                  "raw_rows": int(len(raw_gap)), "valid_rows": int(len(gap)),
                  "valid_benign_rows": int((gap.y == 0).sum()),
                  "valid_phishing_rows": int((gap.y == 1).sum()),
                  "use": "exclusion reference only; not fit, calibration, or test"}
    per_period = []
    for role, frame in roles.items():
        for row in frame.groupby(["month", "split", "y"], sort=True).size().reset_index(name="retained_rows").to_dict("records"):
            per_period.append({"role": role, **row})
    eligible = all(r["eligible"] for r in records) and cleaning["outside_documented_window_rows"] == 0
    audit = {
        "phase": "9.1-prep", "scope": old["scope"],
        "amendment_reason": "original March-April calibration contained zero benign rows; October 2024 has both classes before either future test",
        "original_audit_sha256": ORIGINAL_SHA, "original_outputs_verified": old["output_sha256"],
        "original_audit_reproduced": True, "test_cohorts_unchanged": True,
        "release": release, "previous": previous, "python": platform.python_version(), "versions": versions,
        "protocol_sha256": digest(PROTOCOL), "audit_code_sha256": digest(__file__),
        "original_audit_code_sha256": old["audit_code_sha256"],
        "original_protocol_sha256": old["protocol_sha256"],
        "download_code_sha256": old["download_code_sha256"],
        "prior_code_sha256": p5.PRIOR_CODE,
        "windows": WINDOWS, "gap": gap_record, "cleaning": cleaning,
        "cohorts": records, "overlap": overlaps, "structure_shares": structure,
        "test_exclusion_reference": "all valid pre-May-2025 rows, including unused gap, exactly as Phase 9.0",
        "early_late_shared_domain_count": shared,
        "minimum_rows_and_domains_per_class": p9.MIN_COVERAGE,
        "primary_representation": p9.PRIMARY, "target_fpr": p9.CAP,
        "original_train_test_roles_preserved_as_audit_metadata_only": True,
        "eligible": eligible, "training_run": False, "predictions_run": False, "embedded_urls_visited": False,
    }
    p5.log("5/5 saving aggregate audit only; no fitting or inference", start)
    tmp.mkdir(parents=True)
    for table, name in ((monthly, "monthly_raw.csv"), (pd.DataFrame(per_period), "monthly_retained.csv"),
                        (pd.DataFrame(records), "cohorts.csv"), (pd.DataFrame(overlaps), "overlap.csv"),
                        (pd.DataFrame(structure), "structure_shares.csv"), (pd.DataFrame([gap_record]), "gap.csv")):
        table.to_csv(tmp / name, index=False)
    audit["output_sha256"] = {p.name: digest(p) for p in sorted(tmp.glob("*.csv"))}
    p5.write_json(tmp / "audit.json", audit)
    tmp.rename(dest)
    print(f"Phase 9.1 audit finished in {dest}. All partitions eligible: {eligible}.", flush=True)
    print("Original early and late test memberships exactly preserved. No training or predictions.", flush=True)
    print(f"Audit SHA-256: {digest(dest / 'audit.json')}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["audit"])
    parser.add_argument("--data-dir", default="data/phreshphish")
    parser.add_argument("--out", default="results_phase9_1_audit")
    parser.add_argument("--reference", default="results_phase8")
    parser.add_argument("--original", default="results_phase9_audit")
    args = parser.parse_args()
    try:
        run_audit(args.data_dir, args.out, args.reference, args.original)
    except Exception as exc:
        if isinstance(exc, ValueError) and str(exc).startswith((
            "Original ", "Expected ", "Unexpected ", "Phase 8 ", "Earlier ",
            "Projection ", "October ", "Frozen ", "Revised ", "Unused ",
            "Temporal ", "Repeated ", "Unknown ", "Unrecognized ", "Invalid ",
        )):
            print(f"STOPPED: {exc}", file=sys.stderr)
        elif isinstance(exc, FileExistsError):
            print("STOPPED: Output directory or partial output already exists. Preserve it.", file=sys.stderr)
        else:
            print(f"STOPPED: {type(exc).__name__}. Check original files and environment; do not bypass gates.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
