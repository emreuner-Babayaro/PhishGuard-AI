"""Phase 3B: audit a new recorded URL dataset, then evaluate frozen models offline."""
import argparse
import csv
import json
import platform
import sys
import time
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
import tldextract

from .data import artifact_audit, canonical, validate
from .experiment import log
from .features import domain_group
from .phase3 import TRAIN_HASH, VALIDATION, metrics, sha256
from .phase3_features import REPRESENTATIONS, feature_sets
from .phishstorm import loose, plausible, prepare

SOURCE = "https://data.mendeley.com/datasets/65z9twcx3r/2"
DOI = "10.17632/65z9twcx3r.2"
SOURCE_COUNTS = {0: 100000, 1: 16600}
EXPECTED_PHASE3_MANIFEST = "3c90a1220f3ab533db787892c454aef70c63e4c47d3099c63acb89418f3236b3"
PHISHSTORM_HASH = "14f9cc826544f7e416bd88d3d247c4a86f35600b661f33347d059ace7bf63949"
EXPECTED_MODELS = {
    "full_original": "e1032617810ebe5c8fc3620cacb55016d262d97bb188dfedccad03432b754c75",
    "normalized_full": "de74408da6ee41fdc160f1ff54768f187debb06bb76884167e99b4789b56913d",
    "host_original": "2ed3036277f2be8ef46e69f920c599b2944acd9351a54526ef13c038799bbf05",
    "host_lexical": "db66b9f4dc36d6164aba74add4f8e236a71178a815ad90ba9684fd6f0724f108",
}
PRIMARY = "both_disjoint"
MIN_CLASS_ROWS = 100
MIN_CLASS_DOMAINS = 100


def clean_urlphish(path, expected_counts=SOURCE_COUNTS):
    """Strict UTF-8 CSV, source labels 0 benign / 1 phishing, no inferred labels."""
    try:
        with open(path, encoding="utf-8-sig", newline="") as f:
            reader = csv.reader(f, strict=True)
            header = next(reader)
            matches = {k: [i for i, c in enumerate(header) if c.strip().casefold() == k]
                       for k in ("url", "label")}
            if any(len(v) != 1 for v in matches.values()):
                raise ValueError("Expected one raw URL column and one label column; no feature-only table.")
            ui, li = matches["url"][0], matches["label"][0]
            url_col, label_col = header[ui], header[li]
            pairs = []
            for row in reader:
                if len(row) != len(header):
                    raise ValueError(f"Malformed CSV record ending at physical line {reader.line_num}.")
                pairs.append((row[ui], row[li]))
    except (csv.Error, StopIteration) as exc:
        raise ValueError("Malformed or empty CSV; review original data source.") from exc
    raw = pd.DataFrame(pairs, columns=["_url", "_label"], dtype=str)
    labels = raw["_label"].str.strip().map({"0": 0, "0.0": 0, "1": 1, "1.0": 1})
    if labels.isna().any() or set(labels) != {0, 1}:
        raise ValueError("Unknown/missing labels; no guessing or relabeling.")
    counts = {int(k): int(v) for k, v in labels.value_counts().items()}
    if expected_counts is not None and counts != expected_counts:
        raise ValueError(f"Raw class counts {counts} differ from the documented version 2 counts {expected_counts}. Review source or format before proceeding.")
    d = pd.DataFrame({"url": raw["_url"].str.strip(), "y": labels.astype(int)})
    bad = ((d.url == "") | raw["_url"].str.contains(r"[\x00-\x1f\x7f-\x9f]", regex=True))
    bad = bad | ~d.url.map(plausible)
    bad_counts = {str(y): int((bad & (d.y == y)).sum()) for y in (0, 1)}
    d = d.loc[~bad].copy()
    d["key"] = d.url.map(canonical)
    conflict = d.groupby("key").y.transform("nunique") > 1
    keep = d.loc[~conflict].drop_duplicates("key").reset_index(drop=True)
    report = {"raw_rows": len(raw), "raw_by_class": {str(y): counts[y] for y in (0, 1)},
              "invalid_url_rows_by_class": bad_counts,
              "conflicting_label_rows": int(conflict.sum()),
              "duplicate_rows_removed": len(d) - int(conflict.sum()) - len(keep),
              "clean_rows": len(keep),
              "clean_by_class": {str(y): int((keep.y == y).sum()) for y in (0, 1)},
              "source_url_column": url_col, "source_label_column": label_col,
              "encoding": "utf-8-sig (strict)", "official_counts_match": expected_counts is not None}
    if set(keep.y) != {0, 1}:
        raise ValueError("Both classes required after cleaning.")
    return keep, report


def check_frozen(train, phishstorm, reference):
    reference = Path(reference)
    manifest_path = reference / "manifest.json"
    if sha256(manifest_path) != EXPECTED_PHASE3_MANIFEST:
        raise ValueError("Phase 3A manifest bytes differ from the reviewed original.")
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (m.get("protocol_version") != "3.0A" or m.get("seed") != 42 or m.get("folds") != 5
        or m.get("threshold") != 0.5 or m.get("train_sha256") != TRAIN_HASH
        or m.get("external_sha256") != PHISHSTORM_HASH
        or m.get("validation") != VALIDATION or m.get("model_sha256") != EXPECTED_MODELS
        or m.get("classifier") != {"name": "random_forest", "n_estimators": 100, "min_samples_leaf": 2}):
        raise ValueError("Original Phase 3A model manifest differs from the reviewed result.")
    versions = {"sklearn": sklearn.__version__, "pandas": pd.__version__,
                "numpy": np.__version__, "tldextract": tldextract.__version__}
    for name, version in versions.items():
        if m.get(name) != version:
            raise ValueError(f"Expected {name} {m.get(name)}, found {version}.")
    if sha256(train) != TRAIN_HASH or sha256(phishstorm) != PHISHSTORM_HASH:
        raise ValueError("Training or prior PhishStorm input differs from previous run.")
    for name, expected in m["code_sha256"].items():
        if sha256(Path(__file__).with_name(name)) != expected:
            raise ValueError(f"Frozen source file differs: {name}")
    if sha256(Path(__file__).parents[1] / "docs" / "PROTOCOL_PHASE3.md") != m["protocol_sha256"]:
        raise ValueError("Previous Phase 3A protocol differs.")
    for name, expected in EXPECTED_MODELS.items():
        path = reference / "models" / f"{name}.joblib"
        if sha256(path) != expected:
            raise ValueError(f"Frozen model differs: {name}")
    return m, sha256(manifest_path)


def membership(target, reference):
    """No raw URLs are exported. Report overlap under three fixed definitions."""
    domain = set(reference.url.map(domain_group))
    exact = set(reference.key)
    loose_keys = set(reference.url.map(loose))
    return {"domain": target.url.map(domain_group).isin(domain).to_numpy(),
            "canonical": target.key.isin(exact).to_numpy(),
            "loose": target.url.map(loose).isin(loose_keys).to_numpy()}


def make_cohorts(target, train, previous):
    t = membership(target, train)
    p = membership(target, previous)
    ts = t["domain"] | t["canonical"] | t["loose"]
    ps = p["domain"] | p["canonical"] | p["loose"]
    masks = {"cleaned": np.ones(len(target), dtype=bool),
             "train_disjoint": ~ts, PRIMARY: ~(ts | ps)}
    overlap = {"training": {k: int(v.sum()) for k, v in t.items()},
               "previous_phishstorm": {k: int(v.sum()) for k, v in p.items()},
               "union": {k: int((t[k] | p[k]).sum()) for k in t}}
    groups = target.url.map(domain_group).to_numpy()
    y = target.y.to_numpy()
    records = []
    for name, mask in masks.items():
        row = {"subset": name, "rows": int(mask.sum())}
        for cls, label in ((0, "benign"), (1, "phishing")):
            c = pd.Series(groups[mask & (y == cls)]).value_counts()
            row.update({f"{label}_rows": int(c.sum()), f"{label}_domains": len(c),
                        f"{label}_largest_domain_share": float(c.max() / c.sum()) if len(c) else None})
        row["eligible"] = all(row[f"{label}_rows"] >= MIN_CLASS_ROWS and
                              row[f"{label}_domains"] >= MIN_CLASS_DOMAINS
                              for label in ("benign", "phishing"))
        records.append(row)
    return masks, records, overlap


def inspect_inputs(train, phishstorm, urlphish, reference, start):
    log("1/3 verifying original data and frozen Phase 3A model hashes; no model loading", start)
    frozen, frozen_hash = check_frozen(train, phishstorm, reference)
    log("2/3 loading datasets as offline text; no model prediction", start)
    tr, tr_report = validate(pd.read_csv(train, encoding="utf-8-sig"))
    if tr_report != VALIDATION:
        raise ValueError("Training validation counts differ from Phase 3A.")
    old, _ = prepare(phishstorm)
    if len(old) != 95802:
        raise ValueError("PhishStorm cleaning differs.")
    ext, report = clean_urlphish(urlphish)
    log("3/3 auditing overlap and class coverage", start)
    masks, records, overlap = make_cohorts(ext, tr, old)
    shares = []
    for name, mask in masks.items():
        sub = ext.loc[mask].sort_index()
        a = artifact_audit(sub).reset_index(names="class")
        a.insert(0, "subset", name)
        shares.append(a)
    audit = {"protocol": "3.0B", "source": SOURCE, "doi": DOI,
             "urlphish_sha256": sha256(urlphish),
             "train_sha256": TRAIN_HASH, "phishstorm_sha256": PHISHSTORM_HASH,
             "frozen_manifest_sha256": frozen_hash, "frozen_models": EXPECTED_MODELS,
             "protocol_sha256": sha256(Path(__file__).parents[1] / "docs" / "PROTOCOL_PHASE3B.md"),
             "phase3b_code_sha256": sha256(Path(__file__)),
             "record_disposition": report, "overlap": overlap, "cohorts": records,
             "primary_subset": PRIMARY, "primary_eligible": next(r["eligible"] for r in records if r["subset"] == PRIMARY),
             "min_class_rows": MIN_CLASS_ROWS, "min_class_domains": MIN_CLASS_DOMAINS,
             "threshold": 0.5, "model_predictions_run": False}
    return frozen, ext, masks, audit, pd.concat(shares, ignore_index=True)


def predict_frozen(frozen, ext, masks, records, reference):
    X = feature_sets(ext.url)
    y = ext.y.to_numpy()
    rows = []
    for name in REPRESENTATIONS:
        path = Path(reference) / "models" / f"{name}.joblib"
        if sha256(path) != EXPECTED_MODELS[name]:
            raise ValueError(f"Model hash differs: {name}")
        # Only load these exact locally generated artifacts after hash verification.
        bundle = joblib.load(path)
        if (bundle["representation"] != name or bundle["threshold"] != 0.5 or
                list(bundle["columns"]) != frozen["feature_columns"][name] or
                list(X[name]) != list(bundle["columns"])):
            raise ValueError(f"Inconsistent frozen feature/model bundle: {name}")
        model = bundle["model"]
        if list(model.classes_) != [0, 1]:
            raise ValueError(f"Unexpected classifier class ordering: {name}")
        p = model.predict_proba(X[name])[:, 1]
        if not np.isfinite(p).all():
            raise ValueError(f"Nonfinite prediction: {name}")
        for info in records:
            subset = info["subset"]
            mask = masks[subset]
            record = {"representation": name, **info}
            if set(y[mask]) == {0, 1}:
                record.update(metrics(y[mask], p[mask]))
            rows.append(record)
    return pd.DataFrame(rows)


def run(mode, train, phishstorm, urlphish, reference="results_phase3",
        audit_dir="results_phase3b_audit", out="results_phase3b"):
    audit_dir, out = Path(audit_dir), Path(out)
    dest = audit_dir if mode == "audit" else out
    tmp = dest.with_name(dest.name + ".partial")
    if dest.exists() or tmp.exists():
        raise FileExistsError(f"{dest} or {tmp} exists. Preserve previous results; no overwrite.")
    if mode == "evaluate" and not (audit_dir / "audit.json").is_file():
        raise ValueError("Run audit first and review its outputs before evaluating.")
    start = time.perf_counter()
    frozen, ext, masks, audit, shares = inspect_inputs(train, phishstorm, urlphish, reference, start)
    if mode == "audit":
        tmp.mkdir(parents=True)
        (tmp / "audit.json").write_text(json.dumps(audit, indent=2, allow_nan=False), encoding="utf-8")
        pd.DataFrame(audit["cohorts"]).to_csv(tmp / "cohorts.csv", index=False)
        shares.to_csv(tmp / "structure_shares.csv", index=False)
        tmp.rename(dest)
        print(f"Audit finished in {dest}. Primary subset eligible: {audit['primary_eligible']}. No predictions run.", flush=True)
        return
    if json.loads((audit_dir / "audit.json").read_text(encoding="utf-8")) != audit:
        raise ValueError("Recomputed audit differs from the recorded audit. Review discrepancy before inference.")
    if not audit["primary_eligible"]:
        raise ValueError("Primary cohort fails predefined per-class coverage minimum; no model scores produced.")
    log("Frozen inference: four existing models, no training or threshold tuning", start)
    rows = predict_frozen(frozen, ext, masks, audit["cohorts"], reference)
    tmp.mkdir(parents=True)
    rows.to_csv(tmp / "metrics.csv", index=False)
    selected = rows.loc[rows.subset == PRIMARY].set_index("representation")[["recall", "f1", "fpr", "roc_auc"]]
    ax = selected.plot.bar(figsize=(10, 5), rot=15, ylim=(0, 1.04))
    ax.set(title="Phase 3B: URL-Phish — disjoint from both prior corpora", xlabel="", ylabel="Score")
    ax.figure.tight_layout()
    ax.figure.savefig(tmp / "comparison.png", dpi=160)
    plt.close(ax.figure)
    output = {**audit, "model_predictions_run": True, "model_training_run": False,
              "audit_sha256": sha256(audit_dir / "audit.json"),
              "python": platform.python_version(), "sklearn": sklearn.__version__,
              "pandas": pd.__version__, "numpy": np.__version__, "tldextract": tldextract.__version__}
    (tmp / "manifest.json").write_text(json.dumps(output, indent=2, allow_nan=False), encoding="utf-8")
    tmp.rename(dest)
    log(f"finished, outputs in {dest}", start)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("audit", "evaluate"))
    parser.add_argument("--train", required=True)
    parser.add_argument("--phishstorm", required=True)
    parser.add_argument("--urlphish", required=True)
    parser.add_argument("--reference", default="results_phase3")
    parser.add_argument("--audit-dir", default="results_phase3b_audit")
    parser.add_argument("--out", default="results_phase3b")
    try:
        run(**vars(parser.parse_args()))
    except (ValueError, OSError) as exc:
        sys.exit(f"STOPPED: {exc}")
