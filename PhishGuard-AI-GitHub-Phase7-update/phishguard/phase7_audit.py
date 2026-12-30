"""Phase 7: label, provenance, overlap and cohort audit; no fitting or predictions."""
import argparse
import hashlib
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from . import phase5 as p5
from .data import artifact_audit
from .features import parse
from .phase3b import clean_urlphish
from .phase7_inspect import inspect

TARGET = "wangchuk"
WANGCHUK_HASH = "fccce1a99282b3cd8a1fe08fa83350fe44f7afc4c8889a6d0a94ef9c4d7897e3"
EXPECTED_COUNTS = {0: 94919, 1: 54807}
PHASE6_MANIFEST_HASH = "a87b34176facbfd8ad4e8a722a46a37cc7d6d952c853ddf9c7758d2b711c9699"
PRIMARY_REPRESENTATION = "host_lexical"
PRIMARY_POLICY = "worst_source_cap"
CAL_FRACTION = .20
ROOT_HOSTS = ("google.com", "microsoft.com", "apple.com", "wikipedia.org",
              "github.com", "amazon.com", "bbc.com", "nytimes.com", "nasa.gov", "harvard.edu")
PROTOCOL = Path(__file__).parents[1] / "docs" / "PROTOCOL_PHASE7.md"


def verify_previous(reference):
    manifest_path = Path(reference) / "manifest.json"
    if p5.digest(manifest_path) != PHASE6_MANIFEST_HASH:
        raise ValueError("Phase 6 manifest differs from the completed reviewed run.")
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (m["source_input_sha256"] != p5.INPUT_HASHES
            or m["versions"] != p5.PINS or m["fits_completed"] != 6 or not m["training_run"]):
        raise ValueError("Phase 6 provenance is incomplete.")
    root = Path(__file__).parents[1]
    expected = {"phishguard/phase5.py": m["phase5_code_sha256"],
                "phishguard/phase6.py": m["phase6_code_sha256"],
                "docs/PROTOCOL_PHASE5.md": m["phase5_protocol_sha256"],
                "docs/PROTOCOL_PHASE6.md": m["protocol_sha256"]}
    for name, digest in expected.items():
        if p5.digest(root / name) != digest:
            raise ValueError(f"Earlier file hash differs: {name}")
    return expected


def load_target(path):
    info = inspect(path)
    expected = {"sha256": WANGCHUK_HASH, "rows": sum(EXPECTED_COUNTS.values()),
                "malformed_records": 0, "url_column_candidates": [0],
                "label_column_candidates": [1]}
    if any(info[k] != v for k, v in expected.items()):
        raise ValueError("Wangchuk file hash, row count, format or schema differs from review.")
    if ([h["name"] for h in info["header"]] != ["URL", "Label"] or
        info["candidate_label_counts"][0]["counts"] != {str(k): v for k, v in EXPECTED_COUNTS.items()}):
        raise ValueError("Wangchuk labels differ from reviewed class totals.")
    cleaned, report = clean_urlphish(path, expected_counts=EXPECTED_COUNTS)
    return p5.indexed(cleaned), report


def root_matches(frame):
    # Only fixed public root host names appear in the output, never URL strings.
    counts = {host: {0: 0, 1: 0} for host in ROOT_HOSTS}
    for u, y in zip(frame.url, frame.y):
        _, parsed, host = parse(u)
        base = host.removeprefix("www.")
        if base not in counts or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            continue
        try:
            if parsed.username is not None or parsed.password is not None or parsed.port is not None:
                continue
        except ValueError:
            continue
        counts[base][int(y)] += 1
    return [{"known_root_host": h, "internal_0_legitimate": counts[h][0],
             "internal_1_phishing": counts[h][1]} for h in ROOT_HOSTS]


def labels_report(paths, frames, reports):
    phi = pd.read_csv(paths["phiusiil"], usecols=["label"], encoding="utf-8-sig")["label"]
    raw_phi = {int(k): int(v) for k, v in phi.value_counts(dropna=False).items()}
    if raw_phi != {0: 100945, 1: 134850}:
        raise ValueError("PhiUSIIL raw label counts differ from source record.")
    p = reports["phishstorm"]["by_class"]
    raw_counts = {"phiusiil": raw_phi, "phishstorm": {i: int(p[str(i)]["valid"]) for i in (0, 1)},
                  "urlphish": {i: reports["urlphish"]["raw_by_class"][str(i)] for i in (0, 1)},
                  TARGET: EXPECTED_COUNTS}
    statements = {"phiusiil": "UCI explicit: source 1 legitimate, 0 phishing; inverted",
                  "phishstorm": "Aalto explicit: source 0 legitimate, 1 phishing; retained",
                  "urlphish": "Mendeley v2 explicit: source 0 legitimate, 1 phishing; retained",
                  TARGET: "Count-based inference from publisher's unequal totals: 0 legitimate, 1 phishing"}
    rows, checks = [], []
    for source, f in frames.items():
        for raw in (0, 1):
            y = 1 - raw if source == "phiusiil" else raw
            rows.append({"dataset": source, "source_label": raw,
                         "source_count": raw_counts[source][raw],
                         "source_count_scope": "valid_parsed_records" if source == "phishstorm" else "raw_records",
                         "internal_label": y, "internal_meaning": "phishing" if y else "legitimate",
                         "clean_count": int((f.y == y).sum()), "mapping_evidence": statements[source]})
        checks.extend({"dataset": source, **row} for row in root_matches(f))
    return rows, checks


def mask_digest(index):
    a = np.asarray(index, dtype="<i8")
    return hashlib.sha256(a.tobytes()).hexdigest()


def build_plan(frames, minimum=p5.MIN_COVERAGE):
    # All source decisions are independent of the target.
    keep, removed = {}, {}
    for s in p5.SOURCES:
        f = frames[s]
        others = pd.concat([frames[o][["key", "loose_key"]] for o in p5.SOURCES if o != s],
                           ignore_index=True)
        keep[s] = np.flatnonzero(~p5.any_flags(p5.flags(f, others, ("key", "loose_key"))))
        removed[s] = len(f) - len(keep[s])
    pool = pd.concat([frames[s].iloc[keep[s]].assign(source=s, row_id=keep[s])
                      for s in p5.SOURCES], ignore_index=True)
    fit_i, cal_i = next(GroupShuffleSplit(n_splits=1, test_size=CAL_FRACTION,
                         random_state=p5.SEED).split(pool, groups=pool.domain))
    fit, cal0 = pool.iloc[fit_i], pool.iloc[cal_i]
    cal = cal0.loc[~p5.any_flags(p5.flags(cal0, fit))]
    prior = pd.concat([frames[s][list(p5.COLS)] for s in p5.SOURCES], ignore_index=True)
    target = frames[TARGET]
    overlap = p5.flags(target, prior)
    tidx = np.flatnonzero(~p5.any_flags(overlap))
    primary = target.iloc[tidx]
    cohorts = []
    plan = {"fit": {}, "calibration": {}, "test": tidx}
    for source in p5.SOURCES:
        a, b, b0 = (f.loc[f.source == source] for f in (fit, cal, cal0))
        for role, f, residual in (("fit", a, 0), ("calibration", b, len(b0)-len(b))):
            idx = f.row_id.to_numpy(dtype=int)
            plan[role][source] = idx
            cohorts.append({"source": source, "role": role,
                            "cross_source_duplicate_rows_removed": removed[source],
                            "residual_overlap_rows_removed": residual,
                            "ordered_index_sha256": mask_digest(idx),
                            **p5.coverage(f, minimum)})
    cohorts.append({"source": TARGET, "role": "primary_test",
                    "cross_source_duplicate_rows_removed": 0,
                    "residual_overlap_rows_removed": len(target)-len(primary),
                    "ordered_index_sha256": mask_digest(tidx), **p5.coverage(primary, minimum)})
    # Even ineligible partitions must not overlap; avoid p5.assert_isolated's both-class requirement.
    for a, b in ((fit, cal), (fit, primary), (cal, primary), (prior, primary)):
        if any(set(a[k]) & set(b[k]) for k in p5.COLS):
            raise ValueError("Residual domain or URL overlap.")
    summary = []
    for source in (*p5.SOURCES, "union"):
        flags = overlap if source == "union" else p5.flags(target, frames[source])
        summary.append({"reference": source, "target_clean_rows": len(target),
                        **{f"{k}_overlap_rows": int(v.sum()) for k, v in flags.items()},
                        "any_overlap_rows": int(p5.any_flags(flags).sum())})
    for i, s in enumerate(p5.SOURCES):
        a = frames[s].iloc[keep[s]]
        for o in p5.SOURCES[i+1:]:
            b = frames[o].iloc[keep[o]]
            if any(set(a[k]) & set(b[k]) for k in ("key", "loose_key")):
                raise ValueError("Cross-source duplicate remains.")
    return plan, cohorts, summary


def structure(frames, plan):
    groups = [(s, "cleaned", d) for s, d in frames.items()]
    for role in ("fit", "calibration"):
        groups.extend((s, role, frames[s].iloc[i]) for s, i in plan[role].items())
    groups.append((TARGET, "primary_test", frames[TARGET].iloc[plan["test"]]))
    out = []
    for source, role, data in groups:
        if len(data):
            t = artifact_audit(data).reset_index(names="class")
            out.extend({"dataset": source, "role": role, **r} for r in t.to_dict("records"))
    return out


def audit_data(paths, reference, start):
    prior_files = verify_previous(reference)
    p5.log("1/4 verifying original sources, versions and Phase 6 record", start)
    hashes, versions = p5.verify_inputs({s: paths[s] for s in p5.SOURCES})
    p5.log("2/4 loading four sources and checking label mappings (offline)", start)
    frames, cleaning = p5.load_frames(paths)
    frames[TARGET], cleaning[TARGET] = load_target(paths[TARGET])
    labels, roots = labels_report(paths, frames, cleaning)
    p5.log("3/4 auditing fixed fit/calibration and fully overlap-excluded target", start)
    plan, cohorts, overlap = build_plan(frames)
    p5.log("4/4 comparing URL structure and saving aggregate audit", start)
    shares = structure(frames, plan)
    audit = {"protocol": "7.0", "scope": "newly evaluated retrospective corpus; upstream independence not established",
             "primary_representation": PRIMARY_REPRESENTATION, "primary_policy": PRIMARY_POLICY,
             "primary_cohort": "disjoint from all three original cleaned sources by domain, canonical and loose key",
             "target_empirical_fpr": .05, "target_label_evidence": "inference from unequal official class counts",
             "source_input_sha256": {**hashes, TARGET: WANGCHUK_HASH},
             "versions": versions, "python": platform.python_version(),
             "phase6_manifest_sha256": PHASE6_MANIFEST_HASH, "prior_code_sha256": p5.PRIOR_CODE,
             "phase5_6_files_sha256": prior_files,
             "protocol_sha256": p5.digest(PROTOCOL), "audit_code_sha256": p5.digest(__file__),
             "inspection_code_sha256": p5.digest(Path(__file__).with_name("phase7_inspect.py")),
             "seed": p5.SEED, "calibration_group_fraction": CAL_FRACTION,
             "minimum_rows_and_domains_per_class": p5.MIN_COVERAGE, "cleaning": cleaning,
             "labels": labels, "known_root_check": roots, "cohorts": cohorts, "target_overlap": overlap,
             "structure_shares": shares, "eligible": all(r["eligible"] for r in cohorts),
             "training_run": False, "predictions_run": False}
    return frames, plan, audit


def run(paths, reference="results_phase6", out="results_phase7_audit"):
    start = time.perf_counter()
    dest, tmp = p5.destination(out)
    _, _, audit = audit_data(paths, reference, start)
    tmp.mkdir(parents=True)
    for key, name in (("labels", "labels.csv"), ("known_root_check", "known_root_check.csv"),
                      ("cohorts", "cohorts.csv"), ("target_overlap", "overlap.csv"),
                      ("structure_shares", "structure_shares.csv")):
        pd.DataFrame(audit[key]).to_csv(tmp/name, index=False)
    p5.write_json(tmp/"audit.json", audit)
    tmp.rename(dest)
    print(f"Audit finished in {dest}. Eligible: {audit['eligible']}. No training or predictions. Review label evidence before evaluation.", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("--train", "--phishstorm", "--urlphish", "--wangchuk"):
        p.add_argument(flag, required=True)
    p.add_argument("--reference", default="results_phase6")
    p.add_argument("--out", default="results_phase7_audit")
    args = p.parse_args()
    paths = dict(zip((*p5.SOURCES, TARGET), (args.train, args.phishstorm, args.urlphish, args.wangchuk)))
    try:
        run(paths, args.reference, args.out)
    except (ValueError, OSError, KeyError) as exc:
        print(f"STOPPED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
