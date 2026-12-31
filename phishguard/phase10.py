"""Phase 10: fixed-seed sensitivity of the Phase 9 primary hostname policy."""
import argparse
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

from . import phase5 as p5, phase6 as p6, phase9 as p9, phase9_evaluate as prev

ROOT = Path(__file__).parents[1]
PROTOCOL = ROOT / "docs" / "PROTOCOL_PHASE10.md"
REFERENCE_SHA = "89720b6ac83ade67422b152072710d6031e7761ea61c499645aabfcfec14d4d9"
SEEDS = (42, 7, 19, 73, 101, 137, 211, 307, 401, 509)
REP = "host_lexical"
POLICIES = prev.POLICIES
PERIODS = prev.PERIODS
METRICS = ("fpr", "recall", "f1", "precision", "balanced_accuracy", "roc_auc", "average_precision")
COUNTS = ("rows", "phishing_rows", "tn", "fp", "fn", "tp")
RATE_FIELDS = ("accuracy", "precision", "recall", "f1", "fpr", "balanced_accuracy")
EXPECTED_OUTPUTS = {"bootstrap_intervals.csv", "calibration_metrics.csv", "comparison.png",
                    "domain_summary.csv", "freeze_before_tests.json", "metrics.csv",
                    "paired_temporal_contrasts.csv", "primary_result.json", "thresholds.csv"}


def check_outputs(folder, manifest):
    if set(manifest["outputs_sha256"]) != EXPECTED_OUTPUTS:
        raise ValueError("Phase 9 output inventory differs.")
    for name, sha in manifest["outputs_sha256"].items():
        if p5.digest(Path(folder) / name) != sha:
            raise ValueError("Phase 9 output changed: " + name)


def verify_reference(folder):
    folder = Path(folder)
    path = folder/"manifest.json"
    if p5.digest(path) != REFERENCE_SHA:
        raise ValueError("Expected original completed Phase 9.2 manifest.")
    m = p9.read_json(path)
    check_outputs(folder, m)
    if (m["phase"] != "9.2" or m["fits_completed"] != 2 or m["test_evaluations"] != 8
            or m["test_tuning"] or not m["test_cohorts_unchanged"]
            or not m["training_run"] or not m["predictions_run"] or m["embedded_urls_visited"]
            or m["reviewed_audit_sha256"] != prev.REVIEWED_SHA):
        raise ValueError("Phase 9 reference is incomplete or unexpected.")
    if p5.digest(prev.__file__) != m["evaluation_code_sha256"] or p5.digest(prev.PROTOCOL) != m["protocol_sha256"]:
        raise ValueError("Phase 9.2 implementation or protocol differs.")
    for name, sha in m["prior_code_sha256"].items():
        if p5.digest(ROOT/"phishguard"/name) != sha:
            raise ValueError("Earlier code differs: " + name)
    if p5.digest(folder/"freeze_before_tests.json") != m["freeze_sha256"]:
        raise ValueError("Phase 9 freeze record differs.")
    freeze = p9.read_json(folder/"freeze_before_tests.json")
    if (not freeze["models_frozen"] or freeze["test_predictions_run"]
            or freeze["forest_parameters"]["random_state"] != 42):
        raise ValueError("Unexpected original freeze record.")
    return (m, freeze, pd.read_csv(folder/"calibration_metrics.csv"),
            pd.read_csv(folder/"metrics.csv"))


def check_replay(new, old, period=False):
    """Seed-42 aggregate replay: counts exact, thresholds/rates numerical tolerances."""
    fields = ["policy", "period"] if period else ["policy"]
    a = new.loc[new.seed == 42].copy()
    b = old.loc[old.representation == REP].copy()
    n = len(POLICIES) * (len(PERIODS) if period else 1)
    if len(a) != n or len(b) != n or a.duplicated(fields).any() or b.duplicated(fields).any():
        raise ValueError("Incomplete seed-42 reference rows.")
    a = a.set_index(fields).sort_index()
    b = b.set_index(fields).sort_index()
    if not a.index.equals(b.index):
        raise ValueError("Seed-42 reference policies differ.")
    for key in COUNTS:
        if not np.array_equal(a[key], b[key]):
            raise ValueError("Seed-42 replay count mismatch: " + key)
    for key in ("threshold", *RATE_FIELDS, "roc_auc", "average_precision"):
        tol = 1e-6 if key in ("roc_auc", "average_precision") else 1e-12
        if not np.allclose(a[key], b[key], atol=tol, rtol=0):
            raise ValueError("Seed-42 replay numeric mismatch: " + key)
    return True


def fit_and_freeze(fit, cal, tmp, start):
    """No target cohorts accepted by the fit/calibration function."""
    y, cy = fit.y.to_numpy(), cal.y.to_numpy()
    if set(y) != {0, 1} or set(cy) != {0, 1} or fit.date.max() >= cal.date.min():
        raise ValueError("Invalid development classes or chronology.")
    if any(set(fit[k]) & set(cal[k]) for k in p9.KEYS):
        raise ValueError("Development overlap.")
    X = p5.representation_matrix(fit.url, REP)
    cX = p5.representation_matrix(cal.url, REP)
    if list(X.columns) != list(cX.columns):
        raise ValueError("Feature schema differs.")
    weights = p5.fit_weights(y, np.repeat("phreshphish", len(y)))
    models, rows, thresholds = {}, [], {}
    for index, seed in enumerate(SEEDS, 1):
        p5.log(f"fit {index}/{len(SEEDS)} (seed {seed}); source-only calibration", start)
        model = p5.forest().set_params(random_state=seed)
        model.fit(X, y, sample_weight=weights)
        if list(model.classes_) != [0,1]:
            raise ValueError("Unexpected model class order.")
        scores = model.predict_proba(cX)[:,1]
        ts = {"fixed_0_5": .5, "calibrated_cap": p6.threshold_for_cap(scores[cy==0], p9.CAP)}
        for policy, threshold in ts.items():
            row = p6.measurements(cy, scores, threshold)
            if policy == "calibrated_cap" and row["fpr"] > p9.CAP:
                raise ValueError("Calibration cap failed.")
            rows.append(dict(seed=seed, representation=REP, policy=policy, threshold=threshold, **row))
        thresholds[str(seed)] = ts
        models[seed] = model
    frozen = {"all_models_frozen": True, "test_predictions_run": False,
              "representation": REP, "seeds": list(SEEDS), "features": list(X.columns),
              "fit_row_digest": p9.row_digest(fit), "calibration_row_digest": p9.row_digest(cal),
              "forest_parameters": dict(n_estimators=100, min_samples_leaf=2, n_jobs=-1,
                                        class_balanced_sample_weights=True),
              "thresholds": thresholds}
    p5.write_json(tmp/"freeze_before_tests.json", frozen)
    return models, frozen, pd.DataFrame(rows)


def vote_summary(y, votes, n):
    """Publish counts only, never individual per-URL decisions."""
    y, votes = np.asarray(y), np.asarray(votes)
    if n < 2 or y.shape != votes.shape or set(y) != {0,1} or not np.issubdtype(votes.dtype, np.integer) or ((votes < 0) | (votes > n)).any():
        raise ValueError("Invalid vote counts.")
    rows = []
    for cls in (0,1):
        v = votes[y == cls]
        not_flagged, flagged = int((v==0).sum()), int((v==n).sum())
        mixed = len(v)-not_flagged-flagged
        rows.append(dict(class_label=cls, rows=len(v), unanimously_not_flagged=not_flagged,
                         unanimously_flagged=flagged, mixed_decision_rows=mixed,
                         mixed_decision_share=mixed/len(v)))
    return rows


def evaluate(roles, models, frozen, start):
    if list(frozen["seeds"]) != list(SEEDS) or set(models) != set(SEEDS):
        raise ValueError("Complete predetermined seed inventory required.")
    if not frozen["all_models_frozen"] or frozen["test_predictions_run"]:
        raise ValueError("Invalid freeze state.")
    rows, votes_out = [], []
    for period in PERIODS:
        p5.log(f"frozen inference on {period}; all {len(SEEDS)} seeds", start)
        t = roles[period]
        y = t.y.to_numpy()
        X = p5.representation_matrix(t.url, REP)
        if list(X.columns) != frozen["features"]:
            raise ValueError("Test feature schema differs.")
        votes = {policy: np.zeros(len(y), dtype=np.int16) for policy in POLICIES}
        for seed in SEEDS:
            score = models[seed].predict_proba(X)[:, 1]
            for policy in POLICIES:
                threshold = frozen["thresholds"][str(seed)][policy]
                rows.append(dict(period=period, seed=seed, representation=REP, policy=policy,
                                 threshold=threshold, **p6.measurements(y, score, threshold)))
                votes[policy] += score >= threshold
        for policy in POLICIES:
            votes_out.extend(dict(period=period, policy=policy, **r)
                             for r in vote_summary(y, votes[policy], len(SEEDS)))
    return pd.DataFrame(rows), pd.DataFrame(votes_out)


def seed_summary(metrics):
    rows, contrasts, caps = [], [], []
    for policy in POLICIES:
        parts = {}
        for period in PERIODS:
            x = metrics.loc[(metrics.policy == policy) & (metrics.period == period)].set_index("seed")
            if len(x) != len(SEEDS) or set(x.index) != set(SEEDS):
                raise ValueError("Incomplete predetermined seed rows.")
            parts[period] = x.loc[list(SEEDS)]
            caps.append(dict(period=period, policy=policy, seeds=len(x),
                             seeds_meeting_cap=int((x.fpr <= p9.CAP).sum())))
            for metric in METRICS:
                rows.append(dict(period=period,policy=policy,metric=metric,**descriptive(x[metric])))
        for metric in METRICS:
            contrasts.append(dict(contrast="late_minus_early",policy=policy,metric=metric,
                                  **descriptive(parts["late_test"][metric]-parts["early_test"][metric])))
    return pd.DataFrame(rows), pd.DataFrame(contrasts), pd.DataFrame(caps)


def descriptive(values):
    x = np.asarray(values, float)
    if len(x) < 2 or not np.isfinite(x).all():
        raise ValueError("Invalid seed results.")
    return dict(seeds=len(x), mean=float(x.mean()), sample_sd=float(x.std(ddof=1)),
                minimum=float(x.min()), median=float(np.median(x)), maximum=float(x.max()))


def plot(metrics, path):
    fig, axes = plt.subplots(1,2,figsize=(11,5))
    for ax, metric, title in zip(axes, ("fpr","recall"), ("False-positive rate","Phishing recall")):
        for i, period in enumerate(PERIODS):
            for j, policy in enumerate(POLICIES):
                x = metrics[(metrics.period==period)&(metrics.policy==policy)].sort_values("seed")
                y = i*2+j
                color = ("#236B9B","#C27029")[j]
                ax.scatter(x[metric], y+np.linspace(-.10,.10,len(x)), color=color, alpha=.65)
                ax.scatter(x[metric].mean(), y, marker="D", color="black", s=30, label="Mean" if y==0 else None)
        if metric=="fpr":
            ax.axvline(p9.CAP,ls="--",color="gray",label="5% reference")
        values = metrics[metric].to_numpy(float)
        if metric == "fpr": values = np.append(values,p9.CAP)
        margin = max(.005, .1*float(np.ptp(values)))
        lo,hi = max(0,float(values.min())-margin),min(1,float(values.max())+margin)
        ax.set(title=title, xlim=(lo,hi), xlabel="Rate (zoomed axis)", yticks=range(4),
               yticklabels=[f"{p.replace('_',' ')} / {q.replace('_',' ')}" for p in PERIODS for q in POLICIES])
        ax.invert_yaxis(); ax.grid(axis="x",alpha=.2); ax.legend(loc="best")
    fig.suptitle("Phase 10 — fixed chronological cohorts, ten predetermined random seeds")
    fig.tight_layout(); fig.savefig(path,dpi=160,bbox_inches="tight"); plt.close(fig)


def run(args):
    start = time.perf_counter()
    reference, old_freeze, old_cal, old_metrics = verify_reference(args.reference)
    print("Original Phase 9.2 manifest, 9 output hashes and source/protocol verified.", flush=True)
    if args.command == "verify":
        print("No datasets loaded, model training or predictions.",flush=True)
        return
    dest, tmp = p5.destination(args.out)
    roles, audit = prev.load_reviewed(args.data_dir,args.audit_dir,args.original_dir,args.phase8_dir,start)
    if reference["cohorts"] != audit["cohorts"] or reference["release"] != audit["release"]:
        raise ValueError("Phase 9 reference and development/test cohorts differ.")
    tmp.mkdir(parents=True)
    models, frozen, cal = fit_and_freeze(roles["fit"],roles["calibration"],tmp,start)
    freeze_sha = p5.digest(tmp/"freeze_before_tests.json")
    if (frozen["fit_row_digest"] != old_freeze["fit_row_digest"] or
        frozen["calibration_row_digest"] != old_freeze["calibration_row_digest"] or
        frozen["features"] != old_freeze["representations"][REP]["features"]):
        raise ValueError("Frozen development identity differs from Phase 9.")
    check_replay(cal, old_cal)
    print("Seed 42 calibration replay matched. All ten thresholds frozen before tests.",flush=True)
    metrics, votes = evaluate(roles,models,frozen,start)
    del models
    check_replay(metrics,old_metrics,period=True)
    summary, contrasts, caps = seed_summary(metrics)
    primary = {"representation":REP,"primary_policy":"calibrated_cap","seeds":list(SEEDS),
               "seed_42_replay_verified":True,"target_fpr":p9.CAP,
               "periods": {p: {"cap_met_seeds":int(caps[(caps.period==p)&(caps.policy=="calibrated_cap")].iloc[0].seeds_meeting_cap),
                                "fpr":summary[(summary.period==p)&(summary.policy=="calibrated_cap")&(summary.metric=="fpr")].iloc[0].to_dict(),
                                "recall":summary[(summary.period==p)&(summary.policy=="calibrated_cap")&(summary.metric=="recall")].iloc[0].to_dict()}
                           for p in PERIODS},
               "interpretation":"Descriptive variation across fixed seeds conditional on previously scored cohorts; not confidence intervals, new independent validation, or a deployment guarantee."}
    for t,name in ((cal,"calibration_metrics.csv"),(metrics,"seed_metrics.csv"),(summary,"seed_summary.csv"),
                   (contrasts,"paired_temporal_seed_summary.csv"),(caps,"cap_counts.csv"),(votes,"decision_agreement.csv")):
        t.to_csv(tmp/name,index=False)
    p5.write_json(tmp/"primary_result.json",primary)
    plot(metrics,tmp/"comparison.png")
    if p5.digest(tmp/"freeze_before_tests.json") != freeze_sha:
        raise ValueError("Freeze record changed.")
    manifest = dict(phase="10",scope="retrospective fixed-seed sensitivity; no seed selection",
                    phase9_manifest_sha256=REFERENCE_SHA,phase9_audit_sha256=prev.REVIEWED_SHA,
                    release=audit["release"],cohorts=audit["cohorts"],versions=audit["versions"],
                    python=platform.python_version(),protocol_sha256=p5.digest(PROTOCOL),
                    code_sha256=p5.digest(__file__),phase9_code_sha256=p5.digest(prev.__file__),
                    freeze_sha256=freeze_sha,seeds=list(SEEDS),fits_completed=len(SEEDS),
                    test_evaluations=len(metrics),seed_42_replay_verified=True,test_tuning=False,
                    training_run=True,predictions_run=True,embedded_urls_visited=False,
                    raw_predictions_retained=False,model_binaries_retained=False,
                    outputs_sha256={f.name:p5.digest(f) for f in sorted(tmp.iterdir()) if f.is_file()})
    p5.write_json(tmp/"manifest.json",manifest)
    tmp.rename(dest)
    print(f"Finished: {dest}. Aggregate-only results.",flush=True)
    print(json.dumps(primary,indent=2,allow_nan=False),flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["verify","evaluate"])
    parser.add_argument("--reference",default="results_phase9_2")
    parser.add_argument("--data-dir",default="data/phreshphish")
    parser.add_argument("--audit-dir",default="results_phase9_1_audit")
    parser.add_argument("--original-dir",default="results_phase9_audit")
    parser.add_argument("--phase8-dir",default="results_phase8")
    parser.add_argument("--out",default="results_phase10")
    try:
        run(parser.parse_args())
    except FileExistsError:
        print("STOPPED: Output or partial output already exists; preserve it.",file=sys.stderr)
        return 1
    except ValueError as exc:
        # Only explicitly validated, aggregate-level error messages above are exposed.
        safe_prefixes = ("Phase 9 output", "Expected original", "Phase 9 reference", "Phase 9.2 implementation",
                         "Earlier code differs", "Phase 9 freeze", "Unexpected original freeze",
                         "Seed-42 replay", "Incomplete seed-42", "Seed-42 reference",
                         "Invalid development", "Development overlap", "Feature schema",
                         "Unexpected model class", "Calibration cap failed", "Complete predetermined",
                         "Invalid freeze", "Test feature schema", "Incomplete predetermined",
                         "Frozen development", "Freeze record", "Reviewed Phase 9.1",
                         "Earlier reference status", "Reviewed aggregate changed", "Original pinned numerical")
        detail = str(exc) if str(exc).startswith(safe_prefixes) else "Validation failed; report the last stage."
        print(f"STOPPED: {detail} Preserve all files.",file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"STOPPED: {type(exc).__name__}; preserve all files and report the stage.",file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
