"""Phase 5: exploratory, matched-cohort leave-one-corpus-out training.

Never visits URLs or loads old models. Only aggregate outputs are written.
"""
import argparse
import hashlib
import json
import platform
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
import tldextract
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score

from .data import validate
from .experiment import log
from .features import domain_group, parse
from .phase3 import VALIDATION, metrics
from .phase3_features import normalized_full, lexical_host
from .phase3b import clean_urlphish
from .phishstorm import prepare, loose

SOURCES = ("phiusiil", "phishstorm", "urlphish")
REPS = ("normalized_full", "host_lexical")
COLS = ("domain", "key", "loose_key")
INPUT_HASHES = {
    "phiusiil": "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6",
    "phishstorm": "14f9cc826544f7e416bd88d3d247c4a86f35600b661f33347d059ace7bf63949",
    "urlphish": "d68b3cd0648dcf9c775347416ad1a8995e8a025921fbe3871ca6158d4db3c3a1",
}
PINS = {"sklearn": "1.9.1", "numpy": "2.5.4",
        "pandas": "3.0.6", "tldextract": "5.4.0"}
PRIOR_CODE = {
    "phase3.py": "bfe71d030fd14b11e5415ed06c0f32a764a5b525dba84bcb39bc83aea295c0db",
    "phase3_features.py": "c5f941d56308708fbb2b8379de4b6646ce1a3b8caaaf59f93f2266405b240ae8",
    "features.py": "e79cc8da4deea028b790c5da553b1c6dd55211d85c6a2b8d1c6ab7a1e9ffcab0",
    "data.py": "d57bf485b6c9dfadca9b1df5daaa2967b2bbaf355e007615a99dd38f8c47e18f",
    "experiment.py": "14c9caca315972d5e7701db68b366e4aab1efb7691711fa7b58fdfb613c935c3",
    "phishstorm.py": "f4b0dc84124841a91543fefdc7212ed688f7e53eb9ef7ede031c0bceb0313c72",
    "phishstorm_input.py": "0a755ac2e33f6715d35e02d5a66e1dc08980594d3e8fe3fa85aa32482bd0c2ca",
    "phase3b.py": "8b822a35d117086d2b7e98914e6fd10c929936c3b1220f6be77ed88b68b76046",
}
MIN_COVERAGE = 100
SEED = 42
THRESHOLD = 0.5


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify_inputs(paths):
    versions = {k: mod.__version__ for k, mod in (
        ("sklearn", sklearn), ("numpy", np), ("pandas", pd), ("tldextract", tldextract))}
    if versions != PINS:
        raise ValueError(f"Original pinned versions required: {PINS}; found {versions}.")
    for name, expected in PRIOR_CODE.items():
        if digest(Path(__file__).with_name(name)) != expected:
            raise ValueError(f"Prior source bytes changed: {name}. Preserve original code.")
    found = {s: digest(paths[s]) for s in SOURCES}
    if found != INPUT_HASHES:
        raise ValueError("One or more dataset SHA-256 hashes differ from the reviewed inputs.")
    return found, versions


def indexed(frame):
    """Existing cleaning retained; extra keys are for auditing only."""
    d = frame[["url", "y", "key"]].copy().reset_index(drop=True)
    if d.key.duplicated().any() or set(d.y) != {0, 1}:
        raise ValueError("Expected cleaned, unique canonical URL keys and two classes.")
    d["domain"] = d.url.map(domain_group)
    d["loose_key"] = d.url.map(loose)
    return d


def load_frames(paths):
    a, ar = validate(pd.read_csv(paths["phiusiil"], encoding="utf-8-sig"))
    b, br = prepare(paths["phishstorm"])
    c, cr = clean_urlphish(paths["urlphish"])
    if ar != VALIDATION or len(b) != 95802 or len(c) != 115087:
        raise ValueError("Cleaning differs from the earlier experiments.")
    return {s: indexed(d) for s, d in zip(SOURCES, (a, b, c))}, {
        s: r for s, r in zip(SOURCES, (ar, br, cr))}


def flags(target, reference, columns=COLS):
    return {col: target[col].isin(reference[col]).to_numpy() for col in columns}


def any_flags(m):
    return np.logical_or.reduce(list(m.values()))


def coverage(d, minimum=MIN_COVERAGE):
    result = {"rows": len(d), "domains": int(d.domain.nunique())}
    for cls, label in ((0, "benign"), (1, "phishing")):
        vc = d.loc[d.y == cls, "domain"].value_counts()
        result[f"{label}_rows"] = int(vc.sum())
        result[f"{label}_domains"] = len(vc)
        result[f"{label}_largest_domain_share"] = float(vc.max()/vc.sum()) if len(vc) else None
    result["eligible"] = all(result[f"{label}_{field}"] >= minimum
                             for label in ("benign", "phishing")
                             for field in ("rows", "domains"))
    return result


def assert_isolated(train, test):
    if any(set(train[k]) & set(test[k]) for k in COLS):
        raise ValueError("Training/test domain or URL overlap after filtering.")
    if set(train.y) != {0, 1} or set(test.y) != {0, 1}:
        raise ValueError("A training or test partition lacks a class.")


def build_plans(frames, minimum=MIN_COVERAGE):
    """Each target uses one fixed cohort for all six fits, not a different test set per model."""
    plans, records = {}, []
    for target in SOURCES:
        a, b = [s for s in SOURCES if s != target]
        ta, tr_a, tr_b = frames[target], frames[a], frames[b]
        fa, fb = flags(ta, tr_a), flags(ta, tr_b)
        excluded = any_flags(fa) | any_flags(fb)
        test_idx = np.flatnonzero(~excluded)
        # Drop both copies of inter-source exact or loose duplicate keys (including conflicts).
        # Shared domains in the two training datasets alone are allowed.
        ab = flags(tr_a, tr_b, ("key", "loose_key"))
        ba = flags(tr_b, tr_a, ("key", "loose_key"))
        a_idx = np.flatnonzero(~any_flags(ab))
        b_idx = np.flatnonzero(~any_flags(ba))
        partitions = [(target, "test", test_idx), (a, "train", a_idx), (b, "train", b_idx)]
        for source, role, idx in partitions:
            record = {"target": target, "source": source, "role": role,
                      "original_rows": len(frames[source]),
                      "excluded_rows": len(frames[source]) - len(idx),
                      **coverage(frames[source].iloc[idx], minimum)}
            records.append(record)
        if all(r["eligible"] for r in records[-3:]):
            assert_isolated(tr_a.iloc[a_idx], ta.iloc[test_idx])
            assert_isolated(tr_b.iloc[b_idx], ta.iloc[test_idx])
            if any(set(tr_a.iloc[a_idx][k]) & set(tr_b.iloc[b_idx][k]) for k in ("key", "loose_key")):
                raise ValueError("Duplicate keys cross the two retained training sources.")
        plans[target] = {"sources": (a, b), "train": {a: a_idx, b: b_idx},
                         "test": test_idx,
                         "target_overlap": {k: int((fa[k] | fb[k]).sum()) for k in COLS},
                         "train_cross_source_removed": {a: int(any_flags(ab).sum()),
                                                        b: int(any_flags(ba).sum())}}
    return plans, records


def audit_data(paths, start):
    log("1/3 verifying dataset hashes, versions and prior source files", start)
    hashes, versions = verify_inputs(paths)
    log("2/3 loading and indexing the three datasets (offline)", start)
    frames, cleaning = load_frames(paths)
    log("3/3 checking matched test cohorts and training duplicates", start)
    plans, records = build_plans(frames)
    protocol = Path(__file__).parents[1] / "docs" / "PROTOCOL_PHASE5.md"
    audit = {"protocol": "5.0", "scope": "exploratory leave-one-corpus-out; all sources previously inspected",
             "sources": list(SOURCES), "input_sha256": hashes,
             "versions": versions, "python": platform.python_version(),
             "prior_code_sha256": PRIOR_CODE, "phase5_code_sha256": digest(__file__),
             "protocol_sha256": digest(protocol),
             "cleaning": cleaning,
             "cohorts": records,
             "overlap": {s: {k: plans[s][k] for k in ("target_overlap", "train_cross_source_removed")}
                         for s in SOURCES},
             "minimum_rows_and_domains_per_class": MIN_COVERAGE,
             "eligible": all(r["eligible"] for r in records),
             "representations": list(REPS), "seed": SEED, "threshold": THRESHOLD,
             "weighting": "Equal nominal weight per source/class cell; weights sum to training row count",
             "training_run": False}
    return frames, plans, audit


def fit_weights(labels, sources):
    """Assign equal nominal weight to each available source/class combination."""
    labels, sources = np.asarray(labels), np.asarray(sources)
    if len(labels) != len(sources) or not len(labels) or set(labels) != {0, 1}:
        raise ValueError("Invalid training labels or source groups.")
    categories = np.unique(sources)
    weights = np.zeros(len(labels), dtype=float)
    for s in categories:
        for cls in (0, 1):
            mask = (sources == s) & (labels == cls)
            if not mask.any():
                raise ValueError("Each source must contain both classes.")
            weights[mask] = len(labels) / (2 * len(categories) * mask.sum())
    if not np.isclose(weights.sum(), len(labels)):
        raise ValueError("Source/class weights do not sum to training size.")
    return weights


def representation_matrix(urls, rep):
    if rep == "normalized_full":
        return pd.DataFrame([normalized_full(u) for u in urls])
    if rep == "host_lexical":
        return pd.DataFrame([lexical_host(parse(u)[2]) for u in urls])
    raise ValueError("Unknown representation")


def forest():
    return RandomForestClassifier(n_estimators=100, min_samples_leaf=2,
                                  random_state=SEED, n_jobs=-1)


def experiments(frames, plans, start, factory=forest):
    rows = []
    completed = 0
    total = len(SOURCES)*len(REPS)*3
    for rep in REPS:
        log(f"extracting {rep} for all three cleaned datasets", start)
        matrices = {s: representation_matrix(frames[s].url, rep) for s in SOURCES}
        for target in SOURCES:
            plan = plans[target]
            a, b = plan["sources"]
            test_idx = plan["test"]
            test = frames[target].iloc[test_idx]
            X_test = matrices[target].iloc[test_idx]
            y_test = test.y.to_numpy()
            for training_set in ((a,), (b,), (a, b)):
                sizes = [len(plan["train"][s]) for s in training_set]
                X = pd.concat([matrices[s].iloc[plan["train"][s]] for s in training_set], ignore_index=True)
                y = np.concatenate([frames[s].iloc[plan["train"][s]].y.to_numpy() for s in training_set])
                origins = np.concatenate([np.repeat(s, n) for s, n in zip(training_set, sizes)])
                weights = fit_weights(y, origins)
                for s in training_set:
                    assert_isolated(frames[s].iloc[plan["train"][s]], test)
                completed += 1
                name = "+".join(training_set)
                log(f"fit {completed}/{total}: hold out {target}, {rep}, train {name}", start)
                model = factory()
                model.fit(X, y, sample_weight=weights)
                if list(model.classes_) != [0, 1] or list(X.columns) != list(X_test.columns):
                    raise ValueError("Model class order or feature schema differs.")
                p = model.predict_proba(X_test)[:, 1]
                if not np.isfinite(p).all() or np.any((p < 0) | (p > 1)):
                    raise ValueError("Invalid scores.")
                result = metrics(y_test, p)
                record = {"held_out": target, "representation": rep,
                          "training": name, "training_source_count": len(training_set),
                          "train_rows": len(y), "train_phishing_rows": int(y.sum()),
                          "test_rows": len(test), "test_phishing_rows": int(y_test.sum()),
                          **result, "average_precision": float(average_precision_score(y_test, p)),
                          "balanced_accuracy": (result["recall"] + 1 - result["fpr"])/2}
                rows.append(record)
                del model, X, y, p
        del matrices
    return pd.DataFrame(rows)


def contrasts(table):
    results = []
    comparisons = ("f1", "fpr", "recall", "roc_auc", "average_precision", "balanced_accuracy")
    for (target, rep), g in table.groupby(["held_out", "representation"], sort=False):
        pool = g[g.training_source_count == 2]
        singles = g[g.training_source_count == 1]
        if len(pool) != 1 or len(singles) != 2 or g.test_rows.nunique() != 1 or g.test_phishing_rows.nunique() != 1:
            raise ValueError("Expected two single-source and one pooled fit on the same test cohort.")
        p = pool.iloc[0]
        for _, s in singles.iterrows():
            results.append({"held_out": target, "representation": rep,
                            "pooled_training": p.training, "single_training": s.training,
                            "test_rows": int(p.test_rows),
                            **{f"pooled_minus_single_{k}": float(p[k] - s[k]) for k in comparisons}})
    return pd.DataFrame(results)


def write_plot(table, path):
    fig, axes = plt.subplots(3, 2, figsize=(13, 11), sharey=True)
    for i, target in enumerate(SOURCES):
        for j, rep in enumerate(REPS):
            ax = axes[i, j]
            g = table[(table.held_out == target) & (table.representation == rep)]
            pos = np.arange(len(g))
            for k, (field, label, color) in enumerate((
                ("recall", "Recall", "#2879B9"), ("fpr", "FPR", "#F28E2B"),
                ("roc_auc", "ROC-AUC", "#389455"))):
                ax.bar(pos+(k-1)*.24, g[field], .24, label=label, color=color)
            ax.set_xticks(pos, [n.replace("+", " +\n") for n in g.training])
            ax.set_ylim(0, 1.05)
            ax.set_title(f"Hold out {target} | {rep}")
            ax.set_xlabel("Training source(s)")
            ax.grid(axis="y", alpha=.18)
    axes[0, 0].legend(loc="upper center", ncol=3, fontsize=8)
    fig.suptitle("Phase 5: same disjoint test cohort for each single vs pooled training comparison")
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def destination(path):
    out = Path(path)
    tmp = out.with_name(out.name + ".partial")
    if out.exists() or tmp.exists():
        raise FileExistsError(f"{out} or {tmp} already exists. Preserve it; choose another output path.")
    return out, tmp


def write_json(path, payload):
    path.write_text(json.dumps(payload, indent=2, allow_nan=False), encoding="utf-8")


def run(mode, paths, audit_dir="results_phase5_audit", out="results_phase5"):
    start = time.perf_counter()
    dest, tmp = destination(audit_dir if mode == "audit" else out)
    if mode == "evaluate" and not (Path(audit_dir)/"audit.json").is_file():
        raise ValueError("Run audit first and review its results. No training started.")
    frames, plans, audit = audit_data(paths, start)
    if mode == "audit":
        tmp.mkdir(parents=True)
        write_json(tmp/"audit.json", audit)
        pd.DataFrame(audit["cohorts"]).to_csv(tmp/"cohorts.csv", index=False)
        tmp.rename(dest)
        print(f"Audit finished in {dest}. All partitions eligible: {audit['eligible']}. No training run.", flush=True)
        return
    saved = json.loads((Path(audit_dir)/"audit.json").read_text(encoding="utf-8"))
    if saved != audit:
        raise ValueError("Recomputed audit differs from saved audit. No training started.")
    if not audit["eligible"]:
        raise ValueError("Coverage requirement failed. No training started.")
    tmp.mkdir(parents=True)
    log("Audit matched. Training 18 new exploratory models; prior models remain unchanged.", start)
    table = experiments(frames, plans, start)
    if len(table) != 18:
        raise ValueError("Expected all 18 fits.")
    diffs = contrasts(table)
    table.to_csv(tmp/"metrics.csv", index=False)
    diffs.to_csv(tmp/"contrasts.csv", index=False)
    pd.DataFrame(audit["cohorts"]).to_csv(tmp/"cohorts.csv", index=False)
    write_plot(table, tmp/"comparison.png")
    manifest = {**audit,
                "audit_sha256": digest(Path(audit_dir)/"audit.json"),
                "training_run": True, "fits_completed": len(table),
                "model": {"type": "random_forest", "n_estimators": 100, "min_samples_leaf": 2},
                "models_saved": False,
                "outputs_sha256": {p.name: digest(p) for p in sorted(tmp.iterdir())}}
    write_json(tmp/"manifest.json", manifest)
    tmp.rename(dest)
    log(f"finished, outputs in {dest}", start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("audit", "evaluate"))
    for s in ("--train", "--phishstorm", "--urlphish"):
        parser.add_argument(s, required=True)
    parser.add_argument("--audit-dir", default="results_phase5_audit")
    parser.add_argument("--out", default="results_phase5")
    args = parser.parse_args()
    try:
        run(args.mode, dict(zip(SOURCES, (args.train, args.phishstorm, args.urlphish))),
            args.audit_dir, args.out)
    except (ValueError, OSError, KeyError) as e:
        print(f"STOPPED: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
