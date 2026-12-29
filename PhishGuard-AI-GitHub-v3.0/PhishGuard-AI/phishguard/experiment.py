"""Run: python -m phishguard.experiment --data data/PhiUSIIL_Phishing_URL_Dataset.csv"""
import argparse, hashlib, json, platform, time
from pathlib import Path
import joblib, matplotlib, numpy as np, pandas as pd, sklearn
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from .data import artifact_audit, validate
from .features import HOST_COLUMNS, domain_group, featurize

SEED, FOLDS, THRESHOLD, OFFICIAL_ROWS = 42, 5, 0.5, 235795

def models():
    return {"baseline": DummyClassifier(strategy="prior"),
            "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, random_state=SEED)),
            "random_forest": RandomForestClassifier(n_estimators=100, min_samples_leaf=2, n_jobs=-1, random_state=SEED),
            "gradient_boosting": GradientBoostingClassifier(random_state=SEED)}

def score(y, p):
    pred = (p >= THRESHOLD).astype(int)
    tn, fp, _, _ = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"accuracy": accuracy_score(y, pred), "precision": precision_score(y, pred, zero_division=0),
            "recall": recall_score(y, pred, zero_division=0), "f1": f1_score(y, pred, zero_division=0),
            "fpr": fp / (fp + tn) if fp + tn else float("nan"), "roc_auc": roc_auc_score(y, p)}

def splits(y, groups):
    X = np.zeros(len(y))
    return {"random": list(StratifiedKFold(FOLDS, shuffle=True, random_state=SEED).split(X, y)),
            "domain_grouped": list(StratifiedGroupKFold(FOLDS, shuffle=True, random_state=SEED).split(X, y, groups))}

def check_folds(folds_by_split, y, groups, keys):
    """Stop before training if any fold is invalid. Returns one record per fold."""
    records = []
    for split, folds in folds_by_split.items():
        for i, (tr, te) in enumerate(folds):
            for part, idx in (("train", tr), ("test", te)):
                if set(y[idx]) != {0, 1}:
                    raise ValueError(f"{split} fold {i}: {part} set lacks a class")
            if set(keys[tr]) & set(keys[te]):
                raise ValueError(f"{split} fold {i}: same canonical URL in train and test")
            shared = set(groups[tr]) & set(groups[te])
            if split == "domain_grouped" and shared:
                raise ValueError(f"{split} fold {i}: {len(shared)} domains in train and test")
            records.append({"split": split, "fold": i, "train_rows": len(tr), "test_rows": len(te),
                            "test_phishing": int(y[te].sum()), "shared_domains": len(shared),
                            "test_rows_with_seen_domain": float(np.isin(groups[te], groups[tr]).mean())})
    return records

def log(message, start):
    print(f"[{time.perf_counter() - start:8.1f}s] {message}", flush=True)

def latency_ms(model, urls, cols):
    if isinstance(model, RandomForestClassifier):
        model.n_jobs = 1
    times = []
    for u in urls:
        start = time.perf_counter()
        model.predict_proba(featurize([u])[cols])
        times.append((time.perf_counter() - start) * 1000)
    return {"latency_median_ms": np.median(times), "latency_p95_ms": np.percentile(times, 95)}

def run(data_path, out="results"):
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").unlink(missing_ok=True)  # an interrupted run must not look complete
    start = time.perf_counter()
    log("1/5 loading and validating", start)
    clean, report = validate(pd.read_csv(data_path, encoding="utf-8-sig"))
    artifact_audit(clean).to_csv(out / "artifact_audit.csv")
    log(f"2/5 extracting features for {len(clean):,} URLs", start)
    X, y = featurize(clean.url), clean.y.to_numpy()
    groups = clean.url.map(domain_group).to_numpy()
    log("3/5 building and checking folds", start)
    all_folds = splits(y, groups)
    pd.DataFrame(check_folds(all_folds, y, groups, clean.key.to_numpy())).to_csv(out / "leakage.csv", index=False)
    rows, done, total = [], 0, len(all_folds) * FOLDS * 2 * len(models())
    log(f"4/5 running {total} model fits (gradient boosting is slow)", start)
    for split, folds in all_folds.items():
        for i, (tr, te) in enumerate(folds):
            for fs, cols in {"full": list(X.columns), "host_only": HOST_COLUMNS}.items():
                for name, m in models().items():
                    done += 1
                    log(f"fit {done}/{total}: {split}, fold {i + 1}/{FOLDS}, {fs}, {name}", start)
                    m.fit(X.iloc[tr][cols], y[tr])
                    r = score(y[te], m.predict_proba(X.iloc[te][cols])[:, 1])
                    if i == 0:
                        sample = clean.url.iloc[te].sample(min(200, len(te)), random_state=SEED)
                        r.update(latency_ms(m, sample, cols))
                    rows.append({"split": split, "features": fs, "model": name, "fold": i, **r})
    folds_df = pd.DataFrame(rows)
    folds_df.to_csv(out / "fold_metrics.csv", index=False)
    summary = folds_df.drop(columns="fold").groupby(["features", "split", "model"]).agg(["mean", "std"])
    summary.columns = ["_".join(c) for c in summary.columns]
    summary = summary.dropna(axis=1, how="all")
    summary.to_csv(out / "summary.csv")
    for metric in ("f1", "fpr", "roc_auc"):
        for fs in ("full", "host_only"):
            ax = summary.loc[fs][f"{metric}_mean"].unstack("split").plot.bar(figsize=(8, 4.5), rot=15)
            ax.set(ylabel=metric, xlabel="", title=f"{metric}, {fs} features ({FOLDS}-fold mean)")
            ax.figure.tight_layout(); ax.figure.savefig(out / f"{metric}_{fs}.png", dpi=150); plt.close("all")
    # Deployment model: best grouped F1 (selection on CV scores, so not an unbiased estimate).
    best = summary.loc[("full", "domain_grouped")]["f1_mean"].idxmax()
    log(f"5/5 fitting final model ({best}) and saving outputs", start)
    final = models()[best].fit(X, y)
    joblib.dump({"model": final, "name": best, "columns": list(X.columns)}, out / "model.joblib")
    manifest = {"data_sha256": hashlib.sha256(Path(data_path).read_bytes()).hexdigest(),
                "official_row_count": report["raw_rows"] == OFFICIAL_ROWS, "protocol_version": "1.1", "seed": SEED, "folds": FOLDS,
                "threshold": THRESHOLD, "validation": report, "python": platform.python_version(),
                "sklearn": sklearn.__version__, "pandas": pd.__version__, "machine": platform.platform()}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    log(f"finished, outputs in {out}", start)
    return summary

if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--data", required=True); a.add_argument("--out", default="results")
    args = a.parse_args()
    run(args.data, args.out)
