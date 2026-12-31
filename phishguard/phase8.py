"""Retrospective Phase 7 replay, paired domain-cluster uncertainty and aggregate error burden."""
import argparse
import json
import math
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

from . import phase5 as p5, phase6 as p6, phase7 as p7, phase7_audit as a7

REFERENCE_HASH = "b781b29ff8ef99c0a630621362f1b5e53062c5cb3b3a7b60a435a1c9b336cb4b"
PROTOCOL = Path(__file__).parents[1] / "docs" / "PROTOCOL_PHASE8.md"
CONFIGS = tuple((r, p) for r in p5.REPS for p in p6.POLICIES)
PRIMARY = CONFIGS.index((a7.PRIMARY_REPRESENTATION, a7.PRIMARY_POLICY))
BASELINE = CONFIGS.index((a7.PRIMARY_REPRESENTATION, "fixed_0_5"))
COUNTS = ("tn", "fp", "fn", "tp")
COUNT_METRICS = ("accuracy", "precision", "recall", "f1", "fpr", "balanced_accuracy")
RANK_METRICS = ("roc_auc", "average_precision")
CI_METRICS = ("fpr", "recall", "f1", "precision", "balanced_accuracy")
DRAWS = 2000
SEED = 80742
THRESHOLD_TOL = 1e-12
RANK_TOL = 1e-6
PREVALENCES = (.001, .01, .05, .10)


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_csv(path):
    return pd.read_csv(path, float_precision="round_trip")


def verify_reference(reference, audit_dir):
    """Verify original reviewed Phase 7 artifacts, not a substituted rerun."""
    reference = Path(reference)
    audit_path = Path(audit_dir) / "audit.json"
    manifest_path = reference / "manifest.json"
    if p5.digest(manifest_path) != REFERENCE_HASH:
        raise ValueError("Expected the exact original Phase 7 manifest (preserve earlier results).")
    m = read_json(manifest_path)
    if not (m["training_run"] and m["predictions_run"] and m["fits_completed"] == 2
            and m["policy_evaluations"] == 6 and m["calibration_evaluations"] == 24
            and m["count_inferred_label_mapping_accepted"]
            and not m["model_binaries_retained"]):
        raise ValueError("Phase 7 reference is incomplete.")
    expected_files = {"calibration_metrics.csv", "comparison.png", "freeze_before_target.json",
                      "metrics.csv", "primary_result.json", "threshold_host_lexical.json",
                      "threshold_normalized_full.json", "thresholds.csv"}
    if set(m["outputs_sha256"]) != expected_files:
        raise ValueError("Phase 7 output inventory differs.")
    for name, expected in m["outputs_sha256"].items():
        if p5.digest(reference / name) != expected:
            raise ValueError(f"Original Phase 7 output hash differs: {name}")
    if p5.digest(audit_path) != m["audit_sha256"]:
        raise ValueError("Original Phase 7 audit hash differs.")
    root = Path(__file__).parents[1]
    for name, key in (("phishguard/phase7.py", "phase7_evaluation_code_sha256"),
                      ("phishguard/phase7_audit.py", "audit_code_sha256"),
                      ("phishguard/phase7_inspect.py", "inspection_code_sha256"),
                      ("docs/PROTOCOL_PHASE7.md", "protocol_sha256")):
        if p5.digest(root / name) != m[key]:
            raise ValueError(f"Original Phase 7 source/protocol differs: {name}")
    audit = read_json(audit_path)
    p7.check_reviewed(audit)
    for key, value in audit.items():
        if key not in ("training_run", "predictions_run") and m.get(key) != value:
            raise ValueError(f"Phase 7 manifest/audit differs: {key}")
    return m, audit, read_json(reference/"freeze_before_target.json")


def close(x, y, tol=THRESHOLD_TOL):
    return math.isclose(float(x), float(y), rel_tol=0, abs_tol=tol)


def compare_freeze(original, replay):
    """Compare both frozen source-only thresholds before target scoring."""
    fields = ("representation", "source_fit_rows", "source_calibration_rows", "features",
              "primary_policy", "target_predictions_run")
    for key in ("protocol", "primary_representation", "primary_policy", "models_frozen",
                "target_predictions_run"):
        if original[key] != replay[key]:
            raise ValueError(f"Replay freeze metadata differs: {key}")
    if set(original["representations"]) != set(p5.REPS) or set(replay["representations"]) != set(p5.REPS):
        raise ValueError("Unexpected frozen representations.")
    identity = {}
    for rep in p5.REPS:
        a, b = original["representations"][rep], replay["representations"][rep]
        if any(a[k] != b[k] for k in fields):
            raise ValueError(f"Replay freeze feature schema or source counts differ: {rep}")
        for key, expected_keys in (("thresholds", set(p6.POLICIES)), ("individual_caps", set(p5.SOURCES))):
            if set(a[key]) != expected_keys or set(b[key]) != expected_keys:
                raise ValueError(f"Unexpected replay threshold keys: {rep}/{key}")
            if any(not close(a[key][k], b[key][k]) for k in expected_keys):
                raise ValueError(f"Replay threshold differs: {rep}/{key}. No target inference.")
        identity[rep] = {"original_model_sha256": a["model_sha256"],
                         "recreated_model_sha256": b["model_sha256"],
                         "model_bytes_match": a["model_sha256"] == b["model_sha256"]}
    return identity


def compare_metrics(original, replay, keys):
    """Strict cell identities/counts and fixed numeric tolerances; no silent acceptance."""
    fields = ("rows", "phishing_rows", *COUNTS)
    def rows(t):
        if t.duplicated(list(keys)).any():
            raise ValueError("Duplicate replay metric key.")
        return {tuple(row[k] for k in keys): row for row in t.to_dict("records")}
    a, b = rows(original), rows(replay)
    if set(a) != set(b):
        raise ValueError("Replay metric row identities differ.")
    mismatches = []
    for key in a:
        for f in fields:
            if a[key][f] != b[key][f]:
                mismatches.append((key, f, a[key][f], b[key][f]))
        for f in ("threshold", *COUNT_METRICS, *RANK_METRICS):
            if not close(a[key][f], b[key][f], RANK_TOL if f in RANK_METRICS else THRESHOLD_TOL):
                mismatches.append((key, f, a[key][f], b[key][f]))
    if mismatches:
        key, field, expected, actual = mismatches[0]
        raise ValueError(f"Replay differs ({len(mismatches)} cells): {key}, {field}, "
                         f"original={expected}, replay={actual}. No bootstrap.")
    return len(a)


def score_recreated(target, original, replay, temp, private, start):
    """Use original thresholds. Return private in-memory label/score vectors only."""
    table, scores = [], {}
    y = target.y.to_numpy()
    for rep in p5.REPS:
        p5.log(f"replay target inference: {rep}; original thresholds", start)
        rec = replay["representations"][rep]
        f = private / f"{rep}.joblib"
        threshold_record = temp / f"threshold_{rep}.json"
        if p5.digest(f) != rec["model_sha256"] or p5.digest(threshold_record) != rec["threshold_record_sha256"]:
            raise ValueError("Recreated private artifact changed before scoring.")
        model = joblib.load(f)
        X = p5.representation_matrix(target.url, rep)
        if list(X.columns) != rec["features"] or list(model.classes_) != [0, 1]:
            raise ValueError("Recreated target feature or class schema differs.")
        score = model.predict_proba(X)[:, 1]
        scores[rep] = score
        for policy in p6.POLICIES:
            t = original["representations"][rep]["thresholds"][policy]
            table.append({"representation": rep, "policy": policy, "threshold": t,
                          **p6.measurements(y, score, t)})
        del X, model
    return pd.DataFrame(table), scores


def cluster_counts(y, domain, scores, thresholds):
    """One shared ordered group index across all configs; no group identifiers returned."""
    y = np.asarray(y)
    domain = np.asarray(domain)
    if len(y) != len(domain) or set(y) != {0, 1} or pd.isna(domain).any() or (domain == "").any():
        raise ValueError("Expected labeled records and complete domain groups.")
    if set(scores) != set(p5.REPS):
        raise ValueError("Expected both replayed representations.")
    ids, unique = pd.factorize(domain, sort=True)
    n = len(unique)
    out = np.zeros((n, len(CONFIGS), 4), dtype=np.int64)
    for j, (rep, policy) in enumerate(CONFIGS):
        s = np.asarray(scores[rep], dtype=float)
        t = float(thresholds[rep][policy])
        if s.shape != y.shape or not np.isfinite(s).all() or ((s < 0)|(s > 1)).any() or not math.isfinite(t):
            raise ValueError("Invalid replay scores or thresholds.")
        pred = s >= t
        # y=0 predicts TN/FP, y=1 predicts FN/TP.
        code = 2*y.astype(int) + pred.astype(int)
        out[:, j, :] = np.bincount(4*ids+code, minlength=4*n).reshape(n, 4)
    if not np.all(out.sum(axis=(0, 2)) == len(y)):
        raise ValueError("Cluster counts do not cover each configuration.")
    return out


def safe_div(a, b):
    a, b = np.broadcast_arrays(np.asarray(a, float), np.asarray(b, float))
    return np.divide(a, b, out=np.zeros_like(a, dtype=float), where=b != 0)


def rates(c):
    tn, fp, fn, tp = np.moveaxis(np.asarray(c), -1, 0)
    rec, fpr = safe_div(tp, tp+fn), safe_div(fp, fp+tn)
    return {"fpr": fpr, "recall": rec, "f1": safe_div(2*tp, 2*tp+fp+fn),
            "precision": safe_div(tp, tp+fp), "balanced_accuracy": (rec+1-fpr)/2}


def bootstrap_counts(counts, draws=DRAWS, seed=SEED, batch=32):
    """Paired joint domain resampling via shared multinomial cluster weights."""
    c = np.asarray(counts)
    if c.ndim != 3 or c.shape[1:] != (len(CONFIGS), 4) or (c < 0).any():
        raise ValueError("Invalid cluster-count tensor.")
    n = len(c)
    if not n or draws <= 0 or batch <= 0 or not c.sum():
        raise ValueError("Empty bootstrap.")
    rng = np.random.default_rng(seed)
    p = np.full(n, 1/n)
    matrix = c.reshape(n, -1).astype(float)
    sampled = []
    for off in range(0, draws, batch):
        weights = rng.multinomial(n, p, size=min(batch, draws-off))
        sampled.append((weights @ matrix).reshape(-1, len(CONFIGS), 4))
    b = np.concatenate(sampled, axis=0)
    # Both class totals are identical across configurations for each draw.
    negative = b[:, 0, :2].sum(axis=1)
    positive = b[:, 0, 2:].sum(axis=1)
    return b[(negative > 0)&(positive > 0)]


def intervals(counts, boot):
    observed, draws = rates(counts.sum(axis=0)), rates(boot)
    def row(point, replicates):
        lo, hi = np.quantile(replicates, [.025, .975], method="linear")
        return {"estimate": float(point), "lower_95": float(lo), "upper_95": float(hi),
                "valid_replicates": len(boot)}
    data, contrasts = [], []
    for j, (rep, policy) in enumerate(CONFIGS):
        for metric in CI_METRICS:
            data.append({"representation": rep, "policy": policy, "metric": metric,
                         **row(observed[metric][j], draws[metric][:, j])})
    for metric in CI_METRICS:
        contrasts.append({"contrast": "host_lexical_worst_source_cap_minus_fixed_0_5", "metric": metric,
                          **row(observed[metric][PRIMARY]-observed[metric][BASELINE],
                                draws[metric][:, PRIMARY]-draws[metric][:, BASELINE])})
    return pd.DataFrame(data), pd.DataFrame(contrasts)


def domain_summary(counts):
    rows = []
    for j, (rep, policy) in enumerate(CONFIGS):
        c = counts[:, j, :]
        for label, denominators, errors in (("legitimate", c[:, :2].sum(axis=1), c[:, 1]),
                                            ("phishing", c[:, 2:].sum(axis=1), c[:, 2])):
            ok = denominators > 0
            total = int(errors.sum())
            n = int(ok.sum())
            sorted_errors = np.sort(errors[ok])[::-1]
            if not n:
                raise ValueError("Missing class-containing groups.")
            error_rate = float(total / denominators.sum())
            macro_error_rate = float(np.mean(errors[ok]/denominators[ok]))
            rows.append({"representation": rep, "policy": policy, "class": label,
                         "class_domains": n, "class_rows": int(denominators.sum()),
                         "error_rows": total, "url_weighted_metric": error_rate if label == "legitimate" else 1-error_rate,
                         "equal_domain_metric": macro_error_rate if label == "legitimate" else 1-macro_error_rate,
                         "metric": "fpr" if label == "legitimate" else "recall",
                         "domains_with_errors": int(np.count_nonzero(errors)),
                         "top_1pct_error_share": float(sorted_errors[:math.ceil(.01*n)].sum()/total) if total else 0.,
                         "top_10pct_error_share": float(sorted_errors[:math.ceil(.1*n)].sum()/total) if total else 0.})
    return pd.DataFrame(rows)


def prevalence_scenarios(counts):
    obs = rates(counts.sum(axis=0))
    rows = []
    for j, (rep, policy) in enumerate(CONFIGS):
        for prev in PREVALENCES:
            tp = 10000*prev*obs["recall"][j]
            fn = 10000*prev-tp
            fp = 10000*(1-prev)*obs["fpr"][j]
            tn = 10000*(1-prev)-fp
            rows.append({"representation": rep, "policy": policy, "assumed_prevalence": prev,
                         "urls": 10000, "expected_tp": tp, "expected_fn": fn, "expected_fp": fp,
                         "expected_tn": tn, "hypothetical_alert_precision": tp/max(tp+fp, 1e-15),
                         "cost_fp_plus_1fn": fp+fn, "cost_fp_plus_10fn": fp+10*fn,
                         "cost_fp_plus_100fn": fp+100*fn})
    return pd.DataFrame(rows)


def plot(ci, output):
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.7), sharey=True)
    labels = [f"{'Full' if r == 'normalized_full' else 'Host'} / "
              f"{dict(zip(p6.POLICIES, ('Fixed .5', 'Pooled cap', 'Worst-source cap')))[p]}"
              + (" (primary)" if i == PRIMARY else "") for i,(r,p) in enumerate(CONFIGS)]
    for ax, metric, title in zip(axes, ("fpr", "recall"), ("False-positive rate", "Phishing recall")):
        rows = ci[ci.metric == metric]
        for i, row in enumerate(rows.itertuples()):
            color = "#a64b20" if i == PRIMARY else "#286e9f"
            ax.hlines(i, row.lower_95, row.upper_95, color=color, linewidth=2)
            ax.scatter(row.estimate, i, color=color, s=30, zorder=3)
        ax.set_xlim(0,1)
        ax.set_title(title); ax.grid(axis="x", alpha=.2)
        if metric == "fpr":
            ax.axvline(.05, color="#555555", linestyle="--", label="5% reference")
            ax.legend(loc="lower right", fontsize=8)
    axes[0].set_yticks(range(len(labels)), labels)
    axes[0].invert_yaxis()
    fig.suptitle("Phase 8 — conditional 95% domain-cluster bootstrap intervals")
    fig.tight_layout()
    fig.savefig(output, dpi=160, bbox_inches="tight"); plt.close(fig)


def run(paths, phase6, phase7, audit_dir, out, accept_count_inferred_labels=False):
    if not accept_count_inferred_labels:
        raise ValueError("Review count-inferred labels; explicit acceptance required.")
    start = time.perf_counter()
    dest, partial = p5.destination(out)
    m, saved, original = verify_reference(phase7, audit_dir)
    p5.log("1/5 original Phase 7 outputs and audit verified; recomputing inputs", start)
    frames, plan, audit = a7.audit_data(paths, phase6, start)
    if audit != saved:
        raise ValueError("Recomputed original audit differs. No training.")
    p7.check_reviewed(audit)
    partial.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="phishguard-phase8-") as d:
        temp = Path(d)
        private = temp / "models"
        private.mkdir()
        prior = {s: frames[s] for s in p5.SOURCES}
        source_plan = {r: plan[r] for r in ("fit","calibration")}
        p5.log("2/5 reconstructing Phase 7 source-only fits (no target tuning)", start)
        cal, _ = p7.fit_and_freeze(prior, source_plan, temp, private, start)
        replay = read_json(temp/"freeze_before_target.json")
        identity = compare_freeze(original, replay)
        ncal = compare_metrics(read_csv(Path(phase7)/"calibration_metrics.csv"), cal,
                               ("representation","policy","calibration_source"))
        target = frames[a7.TARGET].iloc[plan["test"]]
        if len(target) != 62111 or int(target.y.sum()) != 22894 or target.domain.nunique() != 19181:
            raise ValueError("Original primary cohort counts differ.")
        p5.log("3/5 source replay agrees; checking all six target aggregate outcomes", start)
        table, scores = score_recreated(target, original, replay, temp, private, start)
        ntest = compare_metrics(read_csv(Path(phase7)/"metrics.csv"), table, ("representation","policy"))
        if (ncal, ntest) != (24, 6):
            raise ValueError("Expected 24 calibration and six target metric rows.")
        th = {r: original["representations"][r]["thresholds"] for r in p5.REPS}
        counts = cluster_counts(target.y, target.domain, scores, th)
        expected = table.set_index(["representation","policy"]).loc[list(CONFIGS), list(COUNTS)].to_numpy()
        if not np.array_equal(counts.sum(axis=0), expected):
            raise ValueError("Cluster count totals differ from verified outcomes.")
        del frames, prior, target, scores
    p5.log("4/5 paired domain-cluster bootstrap, 2,000 draws", start)
    boot = bootstrap_counts(counts)
    if len(boot) < 1900:
        raise ValueError("Fewer than 1,900 valid bootstrap replicates.")
    ci, delta = intervals(counts, boot)
    ds, sc = domain_summary(counts), prevalence_scenarios(counts)
    result = ci[(ci.representation == a7.PRIMARY_REPRESENTATION)&(ci.policy == a7.PRIMARY_POLICY)]
    primary = {r.metric: {"estimate": r.estimate, "lower_95": r.lower_95, "upper_95": r.upper_95}
               for r in result.itertuples()}
    summary = {"primary_representation": a7.PRIMARY_REPRESENTATION, "primary_policy": a7.PRIMARY_POLICY,
               "target_rows": 62111, "target_domains": int(len(counts)), "bootstrap_draws": DRAWS,
               "valid_draws": len(boot), "discarded_draws": DRAWS-len(boot),
               "primary": primary, "primary_minus_fixed": {
                   r.metric: {"estimate": r.estimate, "lower_95": r.lower_95, "upper_95": r.upper_95}
                   for r in delta.itertuples()},
               "reference_fpr": p6.TARGET_FPR,
               "external_fpr_point_meets_cap": bool(primary["fpr"]["estimate"] <= p6.TARGET_FPR),
               "external_fpr_interval_above_cap": bool(primary["fpr"]["lower_95"] > p6.TARGET_FPR),
               "interpretation": "Retrospective conditional cluster uncertainty; no new population or deployment guarantee."}
    p5.log("5/5 saving aggregate-only outputs", start)
    for name, df in (("replay_metrics.csv", table), ("bootstrap_intervals.csv", ci),
                     ("paired_contrasts.csv", delta), ("domain_summary.csv", ds),
                     ("prevalence_scenarios.csv", sc)):
        df.to_csv(partial/name, index=False)
    p5.write_json(partial/"primary_result.json", summary)
    plot(ci, partial/"comparison.png")
    p5.write_json(partial/"manifest.json", {
        "protocol": "8.0", "scope": "retrospective post-Phase-7 conditional replay and cluster uncertainty",
        "phase7_manifest_sha256": REFERENCE_HASH, "phase7_audit_sha256": m["audit_sha256"],
        "phase6_manifest_sha256": m["phase6_manifest_sha256"], "source_input_sha256": m["source_input_sha256"],
        "versions": audit["versions"], "python": audit["python"], "protocol_sha256": p5.digest(PROTOCOL),
        "phase8_code_sha256": p5.digest(__file__), "audit_recomputed_and_matched": True,
        "thresholds_reproduced_within_absolute_tolerance": THRESHOLD_TOL,
        "rank_metrics_absolute_tolerance": RANK_TOL, "calibration_rows_verified": ncal,
        "target_rows_verified": ntest, "confusion_counts_matched": True, "replay_models": identity,
        "fit_count": 2, "original_target_thresholds_used": True, "original_row_predictions_available": False,
        "target_count_inferred_label_mapping_accepted": True,
        "bootstrap_unit": "registrable_domain", "bootstrap_seed": SEED, "bootstrap_requested": DRAWS,
        "bootstrap_valid": len(boot), "bootstrap_discarded": DRAWS-len(boot),
        "domains": len(counts), "target_rows": 62111, "primary": summary["primary"],
        "only_aggregate_outputs": True, "model_binaries_retained": False,
        "outputs_sha256": {p.name: p5.digest(p) for p in sorted(partial.iterdir())}})
    partial.rename(dest)
    p5.log(f"finished, outputs in {dest}", start)
    print(json.dumps(summary, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify","evaluate"))
    for name in ("train","phishstorm","urlphish","wangchuk"):
        parser.add_argument("--"+name)
    parser.add_argument("--phase6", default="results_phase6")
    parser.add_argument("--phase7", default="results_phase7")
    parser.add_argument("--audit-dir", default="results_phase7_audit")
    parser.add_argument("--out", default="results_phase8")
    parser.add_argument("--accept-count-inferred-labels", action="store_true")
    args = parser.parse_args()
    try:
        if args.mode == "verify":
            m, audit, _ = verify_reference(args.phase7, args.audit_dir)
            print("Phase 7 reference verified. 8 output hashes, original audit and source/protocol hashes agree.")
            print("No input data checks, training or predictions performed in verify mode.")
        else:
            if not all((args.train,args.phishstorm,args.urlphish,args.wangchuk)):
                raise ValueError("Evaluate requires all four original dataset paths.")
            paths = dict(zip((*p5.SOURCES,a7.TARGET),(args.train,args.phishstorm,args.urlphish,args.wangchuk)))
            run(paths,args.phase6,args.phase7,args.audit_dir,args.out,args.accept_count_inferred_labels)
    except (ValueError, OSError, KeyError) as exc:
        print(f"STOPPED: {exc}",file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
