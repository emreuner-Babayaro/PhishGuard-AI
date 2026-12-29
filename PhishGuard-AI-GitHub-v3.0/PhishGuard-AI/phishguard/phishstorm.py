"""Phase 2: PhishStorm recorded-form external stress test. No training, no network."""
import argparse, hashlib, json, sys, time
from pathlib import Path
import joblib, matplotlib, numpy as np, pandas as pd, sklearn
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix
from .data import artifact_audit, canonical, validate
from .experiment import log, score
from .features import domain_group, featurize, parse
from .phishstorm_input import read_phishstorm

def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def plausible(url):
    host = parse(url)[2]
    return ("." in host or ":" in host) and not any(c in host for c in ", \t")

def loose(url):
    """Ignores scheme, leading www, fragment and trailing slash, for overlap counts only."""
    _, p, host = parse(url)
    return f"{host.removeprefix('www.')}{p.path.rstrip('/')}?{p.query}" if host else url

def prepare(phishstorm):
    rows, report = read_phishstorm(phishstorm)
    d = pd.DataFrame(rows, columns=["url", "y"])
    invalid = ~d.url.map(plausible)
    report["unparseable_or_implausible_by_class"] = {str(y): int(((d.y == y) & invalid).sum()) for y in (0, 1)}
    d = d[~invalid].copy()
    d["key"] = d.url.map(canonical)
    conflict = d.groupby("key").y.transform("nunique") > 1
    clean = d[~conflict].drop_duplicates("key").reset_index(drop=True)
    report.update({"conflicting_label_rows": int(conflict.sum()),
                   "duplicates_removed": int((~conflict).sum()) - len(clean),
                   "clean_rows": len(clean)})
    if set(clean.y) != {0, 1}:
        raise ValueError("Both classes required after cleaning.")
    return clean, report

def evaluate(y, p, threshold):
    if threshold != 0.5:
        raise ValueError("v1.1 threshold is 0.5")
    tn, fp, fn, tp = confusion_matrix(y, (p >= threshold).astype(int), labels=[0, 1]).ravel()
    both = len(set(y)) == 2
    m = score(y, p) if both else {}  # undefined metrics stay empty if a class is absent
    return {**m, "tn": tn, "fp": fp, "fn": fn, "tp": tp}

def run(phishstorm, train, results="results", out="results_phishstorm"):
    results, out = Path(results), Path(out)
    tmp = out.with_name(out.name + ".partial")
    if out.exists() or tmp.exists():
        raise FileExistsError(f"{out} or {tmp} already exists. Nothing is overwritten; use --out.")
    start = time.perf_counter()
    log("1/6 checking the frozen v1.1 run", start)
    manifest = json.loads((results / "manifest.json").read_text())
    if manifest.get("protocol_version") != "1.1" or not manifest["official_row_count"]:
        raise ValueError("results/ must come from a v1.1 run on the official dataset")
    if sha256(train) != manifest["data_sha256"] or manifest["data_sha256"] != "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6":
        raise ValueError("--train is not the file the model was trained on")
    if sklearn.__version__ != manifest["sklearn"]:
        raise ValueError(f"Model needs scikit-learn {manifest['sklearn']}")
    if manifest.get("threshold") != 0.5:
        raise ValueError("Expected frozen threshold 0.5")
    if sha256(results / "model.joblib") != "3388454d00f286151bb9ae2b5b6d4f2e852382b29c41ce5c34008b5287b0e834":
        raise ValueError("Model hash differs from the original v1.1 run.")
    bundle = joblib.load(results / "model.joblib")  # trusted local model, hash checked
    if bundle["name"] != "random_forest":
        raise ValueError(f"Saved model is {bundle['name']}, not random_forest. Stopping; nothing is retrained.")
    log("2/6 loading and cleaning both datasets", start)
    ext, report = prepare(phishstorm)
    ref, ref_report = validate(pd.read_csv(train, encoding="utf-8-sig"))
    if ref_report != manifest["validation"]:
        raise ValueError("Training-data validation counts differ from original manifest.")
    log("3/6 checking overlap", start)
    ext["domain"], ref["domain"] = ext.url.map(domain_group), ref.url.map(domain_group)
    seen = ext.domain.isin(set(ref.domain))
    report["overlap"] = {"same_canonical_url": int(ext.key.isin(set(ref.key)).sum()),
                         "same_loose_url": int(ext.url.map(loose).isin(set(ref.url.map(loose))).sum()),
                         "rows_with_training_domain": int(seen.sum())}
    log(f"4/6 extracting features ({len(ext):,} external, {len(ref):,} training URLs)", start)
    X, X_ref = featurize(ext.url), featurize(ref.url)
    log("5/6 predicting", start)
    probs = []
    for i in range(0, len(X), 5000):
        probs.append(bundle["model"].predict_proba(X[bundle["columns"]].iloc[i:i + 5000])[:, 1])
        log(f"    {min(i + 5000, len(X)):,}/{len(X):,}", start)
    probs = np.concatenate(probs)
    rows = []
    for name, mask in {"cleaned": np.ones(len(ext), bool), "domain_disjoint": ~seen.to_numpy()}.items():
        sub = ext[mask]
        info = {"subset": name, "rows": len(sub), "both_classes_present": len(set(sub.y)) == 2}
        for y, label in ((0, "benign"), (1, "phishing")):
            dom = sub[sub.y == y].domain.value_counts()
            info.update({f"{label}_rows": int(dom.sum()), f"{label}_domains": len(dom),
                         f"{label}_largest_domain_share": float(dom.max() / dom.sum()) if len(dom) else None})
        rows.append({**info, **evaluate(sub.y.to_numpy(), probs[mask], manifest["threshold"])})
    log("6/6 comparing structure and saving", start)
    tmp.mkdir(parents=True)
    pd.DataFrame(rows).to_csv(tmp / "metrics.csv", index=False)
    feats, shares = [], []
    for name, data, f in (("PhiUSIIL", ref, X_ref), ("PhishStorm", ext, X)):
        t = f.groupby(data.y.to_numpy()).agg(["mean", "median"]).stack(level=0, future_stack=True)
        feats.append(t.rename_axis(["y", "feature"]).reset_index().assign(dataset=name))
        shares.append(artifact_audit(data).reset_index(names="class").assign(dataset=name))
    pd.concat(feats).to_csv(tmp / "structure_features.csv", index=False)
    sh = pd.concat(shares)
    sh.to_csv(tmp / "structure_shares.csv", index=False)
    ax = sh.set_index(["dataset", "class"])[["https", "www", "has_path"]].plot.bar(figsize=(8, 5), rot=20)
    ax.set(ylabel="share of URLs", xlabel="", title="URL structure by dataset and class")
    ax.figure.tight_layout(); ax.figure.savefig(tmp / "structure.png", dpi=150); plt.close("all")
    report.update({"protocol": "phishstorm-external-1.1", "dataset": "PhishStorm",
                   "representation": "as recorded; scheme absent; no scheme inferred",
                   "threshold": manifest["threshold"], "model": bundle["name"],
                   "sklearn": sklearn.__version__, "pandas": pd.__version__,
                   "sha256": {"phishstorm_zip": sha256(phishstorm), "train": sha256(train),
                              "model": sha256(results / "model.joblib")}})
    (tmp / "manifest.json").write_text(json.dumps(report, indent=2))
    tmp.rename(out)
    log(f"finished, outputs in {out}", start)

if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    for flag in ("--phishstorm", "--train"):
        a.add_argument(flag, required=True)
    a.add_argument("--results", default="results"); a.add_argument("--out", default="results_phishstorm")
    try:
        run(**vars(a.parse_args()))
    except (ValueError, OSError) as e:
        sys.exit(f"STOPPED: {e}")
