"""Phase 6: source-only decision-threshold calibration, exploratory."""
import argparse
import json
import math
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit

from . import phase5 as p5

REFERENCE_HASH = "4478a375d045c06ba3589abba62d6a6eeb25567bac4482130f0ae658fe811b2c"
TARGET_FPR = 0.05
CAL_FRACTION = 0.20
MIN = 100
POLICIES = ("fixed_0_5", "pooled_cap", "worst_source_cap")


def create_splits(frames, old_plans, minimum=MIN):
    """One fixed grouped fit/calibration split per pair; independent of any predictions."""
    plans, records = {}, []
    for target in p5.SOURCES:
        old = old_plans[target]
        # Keep original row index as an internal lookup; never export it.
        pool = pd.concat([frames[s].iloc[old["train"][s]].assign(source=s, row_id=old["train"][s])
                          for s in old["sources"]], ignore_index=True)
        fit_i, cal_i = next(GroupShuffleSplit(n_splits=1, test_size=CAL_FRACTION,
                                             random_state=p5.SEED).split(pool, groups=pool.domain))
        fit, cal_initial = pool.iloc[fit_i], pool.iloc[cal_i]
        # Prior grouping can miss some loose-key equivalents; remove any residual overlap.
        cal = cal_initial.loc[~p5.any_flags(p5.flags(cal_initial, fit))]
        test = frames[target].iloc[old["test"]]
        for source in old["sources"]:
            f, c, c0 = (d.loc[d.source == source] for d in (fit, cal, cal_initial))
            for role, d, removed in (("fit", f, 0), ("calibration", c, len(c0)-len(c))):
                records.append({"target": target, "source": source, "role": role,
                                "residual_overlap_rows_removed": removed, **p5.coverage(d, minimum)})
        records.append({"target": target, "source": target, "role": "test",
                        "residual_overlap_rows_removed": 0, **p5.coverage(test, minimum)})
        if all(r["eligible"] for r in records[-5:]):
            p5.assert_isolated(fit, cal)
            p5.assert_isolated(fit, test)
            p5.assert_isolated(cal, test)
        plans[target] = {"fit": {s: fit.loc[fit.source == s, "row_id"].to_numpy(dtype=int)
                                for s in old["sources"]},
                         "calibration": {s: cal.loc[cal.source == s, "row_id"].to_numpy(dtype=int)
                                        for s in old["sources"]},
                         "test": old["test"]}
    return plans, records


def threshold_for_cap(benign_scores, cap=TARGET_FPR):
    """Smallest representable threshold excluding the first excess benign score.

    Prediction is score >= threshold; tied scores are never split. A threshold
    just above 1 is valid and flags nothing when required by the empirical cap.
    """
    p = np.asarray(benign_scores, dtype=float)
    if p.ndim != 1 or not len(p) or not np.isfinite(p).all() or ((p < 0) | (p > 1)).any():
        raise ValueError("Invalid benign calibration scores.")
    if not 0 <= cap < 1:
        raise ValueError("Expected a false-positive cap in [0, 1).")
    limit = math.floor(cap*len(p))
    boundary = np.sort(p)[::-1][limit]
    t = float(np.nextafter(boundary, np.inf))
    if np.count_nonzero(p >= t) > limit:
        raise ValueError("Threshold did not meet calibration cap.")
    return t


def pick_thresholds(y, scores, sources):
    y, scores, sources = np.asarray(y), np.asarray(scores, float), np.asarray(sources)
    if len(y) != len(scores) or len(scores) != len(sources) or set(y) != {0, 1}:
        raise ValueError("Invalid calibration records.")
    if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
        raise ValueError("Invalid calibration scores.")
    per_source = {}
    for s in sorted(set(sources)):
        mask = sources == s
        if set(y[mask]) != {0, 1}:
            raise ValueError("Both classes required per calibration source.")
        per_source[str(s)] = threshold_for_cap(scores[mask & (y == 0)])
    return {"fixed_0_5": 0.5, "pooled_cap": threshold_for_cap(scores[y == 0]),
            "worst_source_cap": max(per_source.values())}, per_source


def measurements(y, scores, threshold):
    y, p = np.asarray(y), np.asarray(scores, dtype=float)
    if len(y) != len(p) or set(y) != {0, 1} or not np.isfinite(p).all() or ((p < 0) | (p > 1)).any():
        raise ValueError("Invalid measurement input.")
    pred = p >= threshold
    tn = int(((y == 0) & ~pred).sum())
    fp = int(((y == 0) & pred).sum())
    fn = int(((y == 1) & ~pred).sum())
    tp = int(((y == 1) & pred).sum())
    recall, fpr = tp/(tp+fn), fp/(fp+tn)
    return {"rows": len(y), "phishing_rows": int(y.sum()),
            "tn": tn, "fp": fp, "fn": fn, "tp": tp,
            "accuracy": (tn+tp)/len(y), "precision": tp/max(tp+fp, 1),
            "recall": recall, "f1": 2*tp/max(2*tp+fp+fn, 1), "fpr": fpr,
            "balanced_accuracy": (recall+1-fpr)/2,
            "roc_auc": float(roc_auc_score(y, p)),
            "average_precision": float(average_precision_score(y, p))}


def gather(frames, matrices, indices):
    X = pd.concat([matrices[s].iloc[i] for s, i in indices.items()], ignore_index=True)
    y = np.concatenate([frames[s].iloc[i].y.to_numpy() for s, i in indices.items()])
    src = np.concatenate([np.repeat(s, len(i)) for s, i in indices.items()])
    return X, y, src


def audit_inputs(paths, reference, start):
    ref = Path(reference)/"manifest.json"
    if p5.digest(ref) != REFERENCE_HASH:
        raise ValueError("Expected the original completed Phase 5 manifest.")
    previous = json.loads(ref.read_text(encoding="utf-8"))
    if not previous.get("training_run") or previous.get("fits_completed") != 18:
        raise ValueError("Phase 5 is incomplete.")
    frames, old_plans, old_audit = p5.audit_data(paths, start)
    if any(previous.get(k) != v for k, v in old_audit.items() if k != "training_run"):
        raise ValueError("Phase 5 reference and current audit disagree.")
    p5.log("constructing fixed grouped fit/calibration partitions", start)
    plans, records = create_splits(frames, old_plans)
    audit = {"protocol": "6.0", "source_input_sha256": old_audit["input_sha256"],
             "phase5_manifest_sha256": REFERENCE_HASH,
             "phase5_code_sha256": old_audit["phase5_code_sha256"],
             "phase5_protocol_sha256": old_audit["protocol_sha256"],
             "phase6_code_sha256": p5.digest(__file__),
             "protocol_sha256": p5.digest(Path(__file__).parents[1]/"docs"/"PROTOCOL_PHASE6.md"),
             "versions": old_audit["versions"], "python": old_audit["python"],
             "scope": "exploratory; all held-out sources previously examined",
             "calibration_group_fraction": CAL_FRACTION, "target_empirical_fpr": TARGET_FPR,
             "seed": p5.SEED, "policies": list(POLICIES), "minimum_rows_and_domains_per_class": MIN,
             "cohorts": records, "eligible": all(r["eligible"] for r in records), "training_run": False}
    return frames, plans, audit


def experiments(frames, plans, start, tmp, factory=p5.forest):
    """Freeze each model's thresholds before any prediction on its held-out corpus."""
    test_rows, cal_rows, threshold_rows = [], [], []
    count = 0
    for rep in p5.REPS:
        matrices = {s: p5.representation_matrix(frames[s].url, rep) for s in p5.SOURCES}
        for target in p5.SOURCES:
            count += 1
            plan = plans[target]
            X, y, src = gather(frames, matrices, plan["fit"])
            cX, cy, cs = gather(frames, matrices, plan["calibration"])
            p5.log(f"fit {count}/6: {rep}, held out {target}", start)
            model = factory()
            model.fit(X, y, sample_weight=p5.fit_weights(y, src))
            if list(model.classes_) != [0, 1]:
                raise ValueError("Invalid classifier class order.")
            cal_score = model.predict_proba(cX)[:, 1]
            thresholds, individual = pick_thresholds(cy, cal_score, cs)
            # Immutable audit record for this fit, written before target inference.
            freeze = {"held_out": target, "representation": rep, "thresholds": thresholds,
                      "individual_caps": individual, "target_predictions_run": False}
            freeze_path = tmp/f"threshold_{target}_{rep}.json"
            if freeze_path.exists():
                raise ValueError("Threshold record already exists.")
            p5.write_json(freeze_path, freeze)
            for policy, threshold in thresholds.items():
                ident = {"held_out": target, "representation": rep, "policy": policy, "threshold": threshold}
                threshold_rows.append({**ident, "fit_rows": len(y), "calibration_rows": len(cy)})
                for scope in ["all", *sorted(set(cs))]:
                    mask = np.ones(len(cy), bool) if scope == "all" else cs == scope
                    cal_rows.append({**ident, "calibration_source": scope,
                                     **measurements(cy[mask], cal_score[mask], threshold)})
            del X, y, cX, cy, cs
            t_idx = plan["test"]
            t_y = frames[target].iloc[t_idx].y.to_numpy()
            t_p = model.predict_proba(matrices[target].iloc[t_idx])[:, 1]
            for policy, threshold in thresholds.items():
                test_rows.append({"held_out": target, "representation": rep, "policy": policy,
                                  "threshold": threshold, **measurements(t_y, t_p, threshold)})
            del model, t_p, cal_score
        del matrices
    return pd.DataFrame(test_rows), pd.DataFrame(cal_rows), pd.DataFrame(threshold_rows)


def plot_results(table, path):
    fig, axes = plt.subplots(3, 2, figsize=(12, 10), sharey=True)
    for i, target in enumerate(p5.SOURCES):
        for j, rep in enumerate(p5.REPS):
            ax = axes[i, j]
            g = table[(table.held_out == target)&(table.representation == rep)].set_index("policy").loc[list(POLICIES)]
            x = np.arange(3)
            ax.bar(x-.17, g.recall, .34, label="Recall", color="#2879B9")
            ax.bar(x+.17, g.fpr, .34, label="False-positive rate", color="#F28E2B")
            ax.axhline(TARGET_FPR, color="#424242", linestyle="--", linewidth=1, label="Calibration target")
            ax.set_xticks(x, ["Fixed 0.5", "Pooled cap", "Worst-source cap"])
            ax.set_ylim(0, 1.05)
            ax.set_title(f"Hold out {target} | {rep}")
            ax.grid(axis="y", alpha=.15)
    axes[0,0].legend(loc="upper center", fontsize=8)
    fig.suptitle("Phase 6: external performance at source-only thresholds (exploratory)")
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def run(mode, paths, reference="results_phase5", audit_dir="results_phase6_audit", out="results_phase6"):
    start = time.perf_counter()
    dest, tmp = p5.destination(audit_dir if mode == "audit" else out)
    saved_audit = Path(audit_dir)/"audit.json"
    if mode == "evaluate" and not saved_audit.is_file():
        raise ValueError("Audit first. No training started.")
    frames, plans, audit = audit_inputs(paths, reference, start)
    if mode == "audit":
        tmp.mkdir(parents=True)
        p5.write_json(tmp/"audit.json", audit)
        pd.DataFrame(audit["cohorts"]).to_csv(tmp/"cohorts.csv", index=False)
        tmp.rename(dest)
        print(f"Audit finished in {dest}. All partitions eligible: {audit['eligible']}. No training run.")
        return
    if json.loads(saved_audit.read_text(encoding="utf-8")) != audit or not audit["eligible"]:
        raise ValueError("Saved audit differs or is ineligible. No training started.")
    tmp.mkdir(parents=True)
    test, cal, thresholds = experiments(frames, plans, start, tmp)
    if len(test) != 18 or len(cal) != 54 or len(thresholds) != 18:
        raise ValueError("Incomplete expected policy comparisons.")
    test.to_csv(tmp/"metrics.csv", index=False)
    cal.to_csv(tmp/"calibration_metrics.csv", index=False)
    thresholds.to_csv(tmp/"thresholds.csv", index=False)
    pd.DataFrame(audit["cohorts"]).to_csv(tmp/"cohorts.csv", index=False)
    plot_results(test, tmp/"comparison.png")
    p5.write_json(tmp/"manifest.json", {**audit, "training_run": True, "fits_completed": 6,
        "policy_evaluations": 18, "probability_calibration": False, "models_saved": False,
        "audit_sha256": p5.digest(saved_audit),
        "outputs_sha256": {p.name: p5.digest(p) for p in sorted(tmp.iterdir())}})
    tmp.rename(dest)
    p5.log(f"finished, outputs in {dest}", start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("audit", "evaluate"))
    for flag in ("--train", "--phishstorm", "--urlphish"):
        parser.add_argument(flag, required=True)
    parser.add_argument("--reference", default="results_phase5")
    parser.add_argument("--audit-dir", default="results_phase6_audit")
    parser.add_argument("--out", default="results_phase6")
    args = parser.parse_args()
    try:
        run(args.mode, dict(zip(p5.SOURCES, (args.train, args.phishstorm, args.urlphish))),
            args.reference, args.audit_dir, args.out)
    except (ValueError, OSError, KeyError) as exc:
        print(f"STOPPED: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
