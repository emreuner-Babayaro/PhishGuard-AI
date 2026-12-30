"""Phase 7 frozen external evaluation. Never fetch, resolve or publish URLs."""
import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from . import phase5 as p5
from . import phase6 as p6
from . import phase7_audit as p7

# Exact reviewed ordered-index SHA-256 digests from the user's pre-fit audit.
REVIEWED_PARTITIONS = {
    ("phiusiil", "fit"): (180108, 76548, "82383572c341f96b4ec753bc4e85543ed3002182a2739df8fd978a65f99e2689"),
    ("phiusiil", "calibration"): (49422, 23482, "18b12e270c506c16497fd6a0ea9d32fc63053c23de78ec3968a3b1c9ea126520"),
    ("phishstorm", "fit"): (75565, 36565, "2aa056f92747cd2ec26eddf44dd07f84dc3bad781e8ec64e3d5ae17a565f1b8e"),
    ("phishstorm", "calibration"): (20222, 11228, "e4bf6b9cd8939a07c0a29f35a7c9ecf2dd73488b25fef28026fcdd7e168e9d26"),
    ("urlphish", "fit"): (88646, 14073, "5bc2c8d7dbfebacc26206070b1fd36191b15723e4a8f59c537f197e1e63d313c"),
    ("urlphish", "calibration"): (20968, 2463, "74295d942bdd4200603cf5581c1eb34d3f16cba77f97d6aa5287569b1387ba3e"),
    ("wangchuk", "primary_test"): (62111, 22894, "cce261a29dab9a7383c4f01736fc92d7126f9b5dc0545902c6142ceb8ae25dbb"),
}


def check_reviewed(audit):
    if not audit["eligible"] or audit["training_run"] or audit["predictions_run"]:
        raise ValueError("A reviewed, eligible, pre-inference audit is required.")
    if len(audit["cohorts"]) != len(REVIEWED_PARTITIONS):
        raise ValueError("Unexpected number of audited partitions.")
    found = {(r["source"], r["role"]):
             (r["rows"], r["phishing_rows"], r["ordered_index_sha256"]) for r in audit["cohorts"]}
    if found != REVIEWED_PARTITIONS:
        raise ValueError("Partition identities differ from the reviewed audit. No training.")
    if audit["primary_representation"] != p7.PRIMARY_REPRESENTATION or audit["primary_policy"] != p7.PRIMARY_POLICY:
        raise ValueError("Primary configuration differs from the declared protocol.")


def fit_and_freeze(prior_frames, plan, tmp, private_dir, start, factory=p5.forest):
    """Only takes old-source frames. Complete both frozen fits before target scoring."""
    if set(prior_frames) != set(p5.SOURCES):
        raise ValueError("Only the three prior training sources are permitted.")
    if set(plan) != {"fit", "calibration"} or any(set(plan[r]) != set(p5.SOURCES) for r in plan):
        raise ValueError("Only the fixed source fit/calibration partitions are permitted.")
    records, cal_rows, threshold_rows = {}, [], []
    for n, rep in enumerate(p5.REPS, 1):
        p5.log(f"fit {n}/2: {rep}; source-only fitting and calibration", start)
        matrices = {s: p5.representation_matrix(prior_frames[s].url, rep) for s in p5.SOURCES}
        X, y, src = p6.gather(prior_frames, matrices, plan["fit"])
        cX, cy, cs = p6.gather(prior_frames, matrices, plan["calibration"])
        if set(src) != set(p5.SOURCES) or set(cs) != set(p5.SOURCES) or list(X.columns) != list(cX.columns):
            raise ValueError("Unexpected source or feature schema.")
        model = factory()
        model.fit(X, y, sample_weight=p5.fit_weights(y, src))
        if list(model.classes_) != [0, 1]:
            raise ValueError("Model class order differs from phishing-positive convention.")
        scores = model.predict_proba(cX)[:, 1]
        thresholds, individual = p6.pick_thresholds(cy, scores, cs)
        if set(individual) != set(p5.SOURCES) or thresholds["worst_source_cap"] != max(individual.values()):
            raise ValueError("Worst-source cap must cover all three training sources.")
        path = private_dir / f"{rep}.joblib"
        joblib.dump(model, path, compress=3)
        rec = {"representation": rep, "thresholds": thresholds, "individual_caps": individual,
               "source_fit_rows": len(y), "source_calibration_rows": len(cy),
               "features": list(X.columns), "model_sha256": p5.digest(path),
               "primary_policy": p7.PRIMARY_POLICY if rep == p7.PRIMARY_REPRESENTATION else None,
               "target_predictions_run": False}
        freeze = tmp / f"threshold_{rep}.json"
        p5.write_json(freeze, rec)
        records[rep] = {**rec, "threshold_record_sha256": p5.digest(freeze)}
        for policy, threshold in thresholds.items():
            ident = {"representation": rep, "policy": policy, "threshold": threshold}
            threshold_rows.append({**ident, "fit_rows": len(y), "calibration_rows": len(cy),
                                   "primary": rep == p7.PRIMARY_REPRESENTATION and policy == p7.PRIMARY_POLICY})
            for source in ("all", *p5.SOURCES):
                mask = np.ones(len(cy), bool) if source == "all" else cs == source
                m = p6.measurements(cy[mask], scores[mask], threshold)
                if policy == "worst_source_cap" and m["fpr"] > p6.TARGET_FPR:
                    raise ValueError("Worst-source cap failed its calibration constraint.")
                if policy == "pooled_cap" and source == "all" and m["fpr"] > p6.TARGET_FPR:
                    raise ValueError("Pooled cap failed its calibration constraint.")
                cal_rows.append({**ident, "calibration_source": source, **m})
        del X, y, src, cX, cy, cs, matrices, model, scores
    if len(records) != 2 or len(cal_rows) != 24 or len(threshold_rows) != 6:
        raise ValueError("Frozen sources or policy comparisons incomplete.")
    freeze_all = {"protocol": "7.0", "primary_representation": p7.PRIMARY_REPRESENTATION,
                  "primary_policy": p7.PRIMARY_POLICY, "representations": records,
                  "models_frozen": 2, "target_predictions_run": False}
    p5.write_json(tmp/"freeze_before_target.json", freeze_all)
    return pd.DataFrame(cal_rows), pd.DataFrame(threshold_rows)


def score_target(target, tmp, private_dir, start):
    """Read the prior frozen record. No tuning, fitting or threshold updates."""
    frozen = json.loads((tmp/"freeze_before_target.json").read_text(encoding="utf-8"))
    records = frozen["representations"]
    if (set(records) != set(p5.REPS) or frozen["models_frozen"] != 2 or frozen["target_predictions_run"]
            or frozen["primary_representation"] != p7.PRIMARY_REPRESENTATION
            or frozen["primary_policy"] != p7.PRIMARY_POLICY):
        raise ValueError("Both prespecified models must be frozen before target scoring.")
    # Verify both artifacts before creating any target feature matrix.
    for rep, rec in records.items():
        rec_file = tmp/f"threshold_{rep}.json"
        if (p5.digest(rec_file) != rec["threshold_record_sha256"] or
                p5.digest(private_dir/f"{rep}.joblib") != rec["model_sha256"] or
                set(rec["thresholds"]) != set(p6.POLICIES) or rec["target_predictions_run"]):
            raise ValueError("Frozen threshold or private model differs.")
        if json.loads(rec_file.read_text(encoding="utf-8")) != {
                k: v for k, v in rec.items() if k != "threshold_record_sha256"}:
            raise ValueError("Combined freeze and individual threshold record disagree.")
    rows = []
    for rep in p5.REPS:
        p5.log(f"frozen target scoring: {rep}", start)
        rec = records[rep]
        # Only artifacts just serialized by this process in its private temporary directory are loaded.
        model = joblib.load(private_dir/f"{rep}.joblib")
        X = p5.representation_matrix(target.url, rep)
        if list(X.columns) != rec["features"] or list(model.classes_) != [0, 1]:
            raise ValueError("Target feature schema or classifier class order differs.")
        score = model.predict_proba(X)[:, 1]
        y = target.y.to_numpy()
        for policy in p6.POLICIES:
            threshold = rec["thresholds"][policy]
            rows.append({"held_out": p7.TARGET, "subset": "primary_test", "representation": rep,
                         "policy": policy, "threshold": threshold,
                         "primary": rep == p7.PRIMARY_REPRESENTATION and policy == p7.PRIMARY_POLICY,
                         **p6.measurements(y, score, threshold)})
        del X, model, score
    table = pd.DataFrame(rows)
    if len(table) != 6 or int(table.primary.sum()) != 1:
        raise ValueError("Expected all six policy evaluations and one primary row.")
    return table


def primary_summary(table):
    row = table.loc[table.primary].iloc[0]
    baseline = table.loc[(table.representation == p7.PRIMARY_REPRESENTATION) &
                         (table.policy == "fixed_0_5")].iloc[0]
    return {
        "primary_representation": p7.PRIMARY_REPRESENTATION,
        "primary_policy": p7.PRIMARY_POLICY, "subset": "primary_test",
        "target_fpr_cap": p6.TARGET_FPR,
        "external_fpr_cap_met": bool(row.fpr <= p6.TARGET_FPR),
        "primary": {"threshold": float(row.threshold), "recall": float(row.recall),
                    "fpr": float(row.fpr), "f1": float(row.f1), "roc_auc": float(row.roc_auc),
                    "false_positives": int(row.fp), "false_negatives": int(row.fn),
                    "true_positives": int(row.tp), "true_negatives": int(row.tn)},
        "fixed_0_5_baseline": {"recall": float(baseline.recall), "fpr": float(baseline.fpr),
                               "false_positives": int(baseline.fp), "false_negatives": int(baseline.fn)},
        "primary_minus_baseline": {"recall": float(row.recall-baseline.recall),
                                   "fpr": float(row.fpr-baseline.fpr),
                                   "false_positives": int(row.fp-baseline.fp),
                                   "false_negatives": int(row.fn-baseline.fn)},
        "interpretation": "Observed external FPR and recall; a source-only empirical cap is not an external guarantee."
    }


def plot(table, path):
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.7), sharey=True)
    for ax, rep in zip(axes, p5.REPS):
        g = table[table.representation == rep].set_index("policy").loc[list(p6.POLICIES)]
        x = np.arange(3)
        ax.bar(x-.18, g.recall, .36, color="#286e9f", label="Phishing recall")
        ax.bar(x+.18, g.fpr, .36, color="#de8930", label="False-positive rate")
        ax.axhline(p6.TARGET_FPR, linestyle="--", color="#333333", linewidth=1, label="Calibration cap")
        marks = ["Fixed .5", "Pooled cap", "Worst-source cap"]
        if rep == p7.PRIMARY_REPRESENTATION:
            marks[-1] += "\n(primary)"
        ax.set_xticks(x, marks)
        ax.set_title(rep.replace("_", " ").title())
        ax.set_ylim(0, 1.05)
        ax.grid(axis="y", alpha=.2)
    axes[0].set_ylabel("Rate")
    axes[0].legend(loc="upper center", fontsize=8)
    fig.suptitle("Phase 7: Wangchuk — prior-corpus domain/URL-disjoint test")
    fig.tight_layout()
    fig.savefig(path, dpi=170, bbox_inches="tight")
    plt.close(fig)


def run(paths, reference, audit_dir, out, accept_count_inferred_labels=False):
    if not accept_count_inferred_labels:
        raise ValueError("Review the label evidence; Wangchuk mapping is inferred from published counts. "
                         "Use --accept-count-inferred-labels only if you accept this stated limitation.")
    start = time.perf_counter()
    dest, tmp = p5.destination(out)
    audit_path = Path(audit_dir)/"audit.json"
    if not audit_path.is_file():
        raise ValueError("Run and review Phase 7 audit first.")
    saved = json.loads(audit_path.read_text(encoding="utf-8"))
    check_reviewed(saved)
    p5.log("recomputing the complete reviewed audit; no training yet", start)
    frames, plan, audit = p7.audit_data(paths, reference, start)
    if saved != audit:
        raise ValueError("Recomputed audit differs from the saved pre-fit audit. No training.")
    check_reviewed(audit)
    p5.log("reviewed cohort and audit hashes agree", start)
    print("Wangchuk cleaning:", json.dumps(audit["cleaning"][p7.TARGET], ensure_ascii=True), flush=True)
    tmp.mkdir(parents=True)
    prior = {s: frames[s] for s in p5.SOURCES}
    source_plan = {role: plan[role] for role in ("fit", "calibration")}
    with tempfile.TemporaryDirectory(prefix="phishguard-phase7-") as d:
        private_dir = Path(d)
        cal, thresholds = fit_and_freeze(prior, source_plan, tmp, private_dir, start)
        p5.log("both models and thresholds frozen; starting target inference", start)
        target = frames[p7.TARGET].iloc[plan["test"]]
        if len(target) != 62111 or int(target.y.sum()) != 22894:
            raise ValueError("Target count differs from the primary audited cohort.")
        table = score_target(target, tmp, private_dir, start)
    # Temporary model artifacts are removed; only hash and aggregate records remain.
    table.to_csv(tmp/"metrics.csv", index=False)
    cal.to_csv(tmp/"calibration_metrics.csv", index=False)
    thresholds.to_csv(tmp/"thresholds.csv", index=False)
    summary = primary_summary(table)
    p5.write_json(tmp/"primary_result.json", summary)
    plot(table, tmp/"comparison.png")
    p5.write_json(tmp/"manifest.json", {
        **audit, "training_run": True, "predictions_run": True, "fits_completed": 2,
        "policy_evaluations": 6, "calibration_evaluations": 24, "probability_calibration": False,
        "model_binaries_retained": False, "audit_sha256": p5.digest(audit_path),
        "phase7_evaluation_code_sha256": p5.digest(__file__),
        "count_inferred_label_mapping_accepted": True,
        "classifier": {"name": "random_forest", "n_estimators": 100, "min_samples_leaf": 2, "seed": p5.SEED},
        "outputs_sha256": {p.name: p5.digest(p) for p in sorted(tmp.iterdir())}})
    tmp.rename(dest)
    p5.log(f"finished, outputs in {dest}", start)
    print(json.dumps(summary, indent=2), flush=True)


def main():
    a = argparse.ArgumentParser(description=__doc__)
    for flag in ("--train", "--phishstorm", "--urlphish", "--wangchuk"):
        a.add_argument(flag, required=True)
    a.add_argument("--reference", default="results_phase6")
    a.add_argument("--audit-dir", default="results_phase7_audit")
    a.add_argument("--out", default="results_phase7")
    a.add_argument("--accept-count-inferred-labels", action="store_true")
    args = a.parse_args()
    paths = dict(zip((*p5.SOURCES, p7.TARGET), (args.train, args.phishstorm, args.urlphish, args.wangchuk)))
    try:
        run(paths, args.reference, args.audit_dir, args.out, args.accept_count_inferred_labels)
    except (ValueError, OSError, KeyError) as exc:
        print(f"STOPPED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
