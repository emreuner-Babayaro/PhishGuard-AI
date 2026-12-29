"""Exploratory Phase 3A: offline URL representation robustness."""
import argparse
import hashlib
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
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold

from .data import validate
from .experiment import log, score
from .features import domain_group
from .phase3_features import REPRESENTATIONS, feature_sets
from .phishstorm import prepare, loose

SEED = 42
FOLDS = 5
THRESHOLD = 0.5
TRAIN_HASH = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"
VALIDATION = {
    "raw_rows": 235795, "dropped_missing_or_empty": 0,
    "conflicting_label_rows": 2, "duplicate_rows_removed": 897,
    "clean_rows": 234896, "rows_without_hostname": 0, "phishing": 100047,
    "legitimate": 134849,
}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_reference(train, reference):
    reference_path = Path(reference) / "manifest.json"
    manifest = json.loads(reference_path.read_text(encoding="utf-8"))
    if (manifest.get("protocol_version") != "1.1"
            or not manifest.get("official_row_count")
            or manifest.get("data_sha256") != TRAIN_HASH
            or manifest.get("validation") != VALIDATION
            or manifest.get("seed") != SEED or manifest.get("folds") != FOLDS
            or manifest.get("threshold") != THRESHOLD):
        raise ValueError("Expected the original v1.1 experiment manifest.")
    if sha256(train) != TRAIN_HASH:
        raise ValueError("Training dataset differs from the original v1.1 file.")
    for name, current in (("sklearn", sklearn.__version__), ("pandas", pd.__version__)):
        if manifest.get(name) != current:
            raise ValueError(f"Use {name} {manifest.get(name)} from v1.1, not {current}.")
    return sha256(reference_path)


def forest():
    return RandomForestClassifier(n_estimators=100, min_samples_leaf=2,
                                  random_state=SEED, n_jobs=-1)


def metrics(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p >= THRESHOLD, labels=[0, 1]).ravel()
    return {**score(y, p), "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}


def grouped_folds(y, groups, keys):
    cv = StratifiedGroupKFold(FOLDS, shuffle=True, random_state=SEED)
    folds = list(cv.split(np.zeros(len(y)), y, groups))
    audit = []
    held_out = np.zeros(len(y), dtype=int)
    for i, (tr, te) in enumerate(folds):
        shared_domains = len(set(groups[tr]) & set(groups[te]))
        shared_keys = len(set(keys[tr]) & set(keys[te]))
        if (shared_domains or shared_keys or set(y[tr]) != {0, 1}
                or set(y[te]) != {0, 1} or set(tr) & set(te)):
            raise ValueError(f"Invalid grouped fold {i + 1}.")
        held_out[te] += 1
        audit.append({"fold": i, "train_rows": len(tr), "test_rows": len(te),
                      "test_phishing": int(y[te].sum()),
                      "shared_domains": shared_domains, "shared_keys": shared_keys})
    if not np.all(held_out == 1):
        raise ValueError("Each row must be held out exactly once.")
    return folds, pd.DataFrame(audit)


def evaluate(train, external, out, start, make_model=forest, expected_overlap=None):
    """Shared experiment implementation; unit tests use synthetic data only."""
    y = train.y.to_numpy()
    y_ext = external.y.to_numpy()
    groups = train.url.map(domain_group).to_numpy()
    ext_groups = external.url.map(domain_group).to_numpy()
    train_domains = set(groups)
    seen = np.array([g in train_domains for g in ext_groups], dtype=bool)
    masks = {"cleaned": np.ones(len(external), dtype=bool), "domain_disjoint": ~seen}
    for name, mask in masks.items():
        if set(y_ext[mask]) != {0, 1}:
            raise ValueError(f"External subset {name} is missing a class.")
    overlap = {"external_rows": len(external),
               "domain_disjoint_rows": int((~seen).sum()),
               "shared_domain_rows": int(seen.sum()),
               "shared_canonical_rows": int(external.key.isin(set(train.key)).sum()),
               "shared_loose_rows": int(external.url.map(loose).isin(set(train.url.map(loose))).sum())}
    if expected_overlap is not None and overlap != expected_overlap:
        raise ValueError(f"Overlap differs from the existing Phase 2 report: {overlap}")
    log("2/5 constructing and checking grouped folds", start)
    folds, audit = grouped_folds(y, groups, train.key.to_numpy())
    audit.to_csv(out / "leakage.csv", index=False)
    log("3/5 extracting all four feature representations", start)
    X, X_ext = feature_sets(train.url), feature_sets(external.url)
    for name in REPRESENTATIONS:
        if list(X[name]) != list(X_ext[name]) or not (
                np.isfinite(X[name].to_numpy()).all() and np.isfinite(X_ext[name].to_numpy()).all()):
            raise ValueError(f"Invalid or nonmatching feature columns: {name}")
    rows = []
    log("4/5 running 20 grouped cross-validation fits", start)
    for i, (tr, te) in enumerate(folds):
        for name in REPRESENTATIONS:
            log(f"CV fold {i + 1}/5: {name}", start)
            m = make_model().fit(X[name].iloc[tr], y[tr])
            p = m.predict_proba(X[name].iloc[te])[:, 1]
            rows.append({"representation": name, "fold": i, **metrics(y[te], p)})
    f = pd.DataFrame(rows)
    f.to_csv(out / "fold_metrics.csv", index=False)
    agg = f.groupby("representation", sort=False)[["accuracy", "precision", "recall", "f1", "fpr", "roc_auc"]].agg(["mean", "std"])
    agg.columns = ["_".join(s) for s in agg.columns]
    agg.reset_index().to_csv(out / "internal_summary.csv", index=False)
    # All four candidates are refitted and reported. No score-driven selection.
    log("5/5 refitting all four models and running exploratory PhishStorm comparisons", start)
    (out / "models").mkdir()
    external_rows = []
    hashes = {}
    for name in REPRESENTATIONS:
        log(f"external: {name}", start)
        model = make_model().fit(X[name], y)
        p = model.predict_proba(X_ext[name])[:, 1]
        path = out / "models" / f"{name}.joblib"
        joblib.dump({"model": model, "columns": list(X[name]), "representation": name,
                     "threshold": THRESHOLD}, path)
        hashes[name] = sha256(path)
        for subset, mask in masks.items():
            sy, sg = y_ext[mask], ext_groups[mask]
            record = {"representation": name, "subset": subset, "rows": len(sy)}
            for label, cls in ((0, "benign"), (1, "phishing")):
                counts = pd.Series(sg[sy == label]).value_counts()
                record.update({f"{cls}_rows": int(counts.sum()),
                               f"{cls}_domains": len(counts),
                               f"{cls}_largest_domain_share": float(counts.max() / counts.sum())})
            external_rows.append({**record, **metrics(sy, p[mask])})
    ex = pd.DataFrame(external_rows)
    ex.to_csv(out / "external_metrics.csv", index=False)
    plot_data = ex[ex.subset == "domain_disjoint"].set_index("representation")[["f1", "fpr", "roc_auc"]]
    plot_data.columns = ["F1", "FPR", "ROC-AUC"]
    ax = plot_data.plot.bar(figsize=(10, 5), rot=15)
    ax.set(title="Phase 3A: exploratory PhishStorm (domain-disjoint)", xlabel="", ylabel="Score", ylim=(0, 1.04))
    ax.figure.tight_layout()
    ax.figure.savefig(out / "external_comparison.png", dpi=160)
    plt.close(ax.figure)
    return overlap, hashes, {name: list(X[name]) for name in REPRESENTATIONS}


def run(train, phishstorm, reference="results", out="results_phase3"):
    start = time.perf_counter()
    out = Path(out)
    partial = out.with_name(out.name + ".partial")
    if out.exists() or partial.exists():
        raise FileExistsError(f"{out} or {partial} already exists; choose a new --out. No overwrite.")
    log("1/5 checking original dataset and experiment, then loading inputs", start)
    reference_hash = check_reference(train, reference)
    d, report = validate(pd.read_csv(train, encoding="utf-8-sig"))
    if report != VALIDATION:
        raise ValueError("Preprocessing differs from v1.1.")
    ext, ext_report = prepare(phishstorm)
    if len(ext) != 95802:
        raise ValueError("PhishStorm cleaning differs from Phase 2.")
    partial.mkdir(parents=True)
    overlap, models, columns = evaluate(d, ext, partial, start, expected_overlap={
        "external_rows": 95802, "domain_disjoint_rows": 81701,
        "shared_domain_rows": 14101, "shared_canonical_rows": 0,
        "shared_loose_rows": 0})
    manifest = {
        "protocol_version": "3.0A", "scope": "exploratory; previously inspected external dataset",
        "seed": SEED, "folds": FOLDS, "threshold": THRESHOLD,
        "classifier": {"name": "random_forest", "n_estimators": 100, "min_samples_leaf": 2},
        "selection": "none; all four candidates reported",
        "train_sha256": sha256(train), "reference_manifest_sha256": reference_hash,
        "external_sha256": sha256(phishstorm), "validation": report,
        "external_validation": ext_report, "overlap": overlap,
        "feature_columns": columns, "model_sha256": models,
        "python": platform.python_version(), "sklearn": sklearn.__version__,
        "pandas": pd.__version__, "numpy": np.__version__, "tldextract": tldextract.__version__,
        "protocol_sha256": sha256(Path(__file__).parents[1] / "docs" / "PROTOCOL_PHASE3.md"),
        "code_sha256": {name: sha256(Path(__file__).with_name(name)) for name in
                        ("phase3.py", "phase3_features.py", "features.py", "data.py",
                         "experiment.py", "phishstorm.py", "phishstorm_input.py")},
    }
    (partial / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    partial.rename(out)
    log(f"finished, outputs in {out}", start)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", required=True)
    parser.add_argument("--phishstorm", required=True)
    parser.add_argument("--reference", default="results")
    parser.add_argument("--out", default="results_phase3")
    try:
        run(**vars(parser.parse_args()))
    except (ValueError, OSError) as e:
        sys.exit(f"STOPPED: {e}")
