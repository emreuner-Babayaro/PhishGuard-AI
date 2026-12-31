"""Phase 11: retrospective domain-weighted error and persistence diagnostics."""
import argparse
import hashlib
import json
import math
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT / "docs" / "PROTOCOL_PHASE11.md"
REVIEW_PIN = ROOT / "docs" / "PHASE11_REVIEW_PIN.json"
PROTOCOL_VERSION = "1.1"
PHASE10_SHA = "60d1f2054e5250d38adcb10f15c5f422b5f093998d979c922058ded1434e3a91"
PHASE9_SHA = "89720b6ac83ade67422b152072710d6031e7761ea61c499645aabfcfec14d4d9"
SEEDS = (42, 7, 19, 73, 101, 137, 211, 307, 401, 509)
PERIODS = ("early_test", "late_test")
POLICIES = ("fixed_0_5", "calibrated_cap")
REP = "host_lexical"
COUNTS = ("rows", "phishing_rows", "tn", "fp", "fn", "tp")
RATE_FIELDS = ("threshold", "accuracy", "precision", "recall", "f1", "fpr", "balanced_accuracy")
RANK_FIELDS = ("roc_auc", "average_precision")
AGREEMENT_COUNTS = ("rows", "unanimously_not_flagged", "unanimously_flagged", "mixed_decision_rows")
P10_FILES = {"calibration_metrics.csv", "cap_counts.csv", "comparison.png", "decision_agreement.csv",
             "freeze_before_tests.json", "paired_temporal_seed_summary.csv", "primary_result.json",
             "seed_metrics.csv", "seed_summary.csv"}
P9_FILES = {"bootstrap_intervals.csv", "calibration_metrics.csv", "comparison.png",
            "domain_summary.csv", "freeze_before_tests.json", "metrics.csv",
            "paired_temporal_contrasts.csv", "primary_result.json", "thresholds.csv"}
OUTPUTS = {"freeze_before_tests.json", "calibration_replay.csv", "seed_replay_metrics.csv",
           "agreement_replay.csv", "seed_domain_rates.csv", "domain_error_summary.csv",
           "primary_result.json", "comparison.png"}


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, allow_nan=False), encoding="utf-8")


def check_hash(path, expected):
    if digest(path) != expected:
        # Only local artifact basename, never data values or full private paths.
        raise ValueError("Hash changed: " + Path(path).name)


def reviewed_snapshot():
    """Check the externally recorded pre-run code/protocol hashes."""
    pin_sha = digest(REVIEW_PIN)
    pin = read_json(REVIEW_PIN)
    check_hash(REVIEW_PIN, pin_sha)
    snapshot = {"code_sha256": digest(__file__), "protocol_sha256": digest(PROTOCOL),
                "review_pin_sha256": pin_sha, "protocol_version": PROTOCOL_VERSION}
    if pin != {"protocol_version": PROTOCOL_VERSION,
               "code_sha256": snapshot["code_sha256"],
               "protocol_sha256": snapshot["protocol_sha256"],
               "phase10_manifest_sha256": PHASE10_SHA}:
        raise ValueError("Phase 11 review pin differs from executing code or protocol.")
    return snapshot


def check_snapshot(snapshot):
    for path, key in ((__file__, "code_sha256"), (PROTOCOL, "protocol_sha256"),
                      (REVIEW_PIN, "review_pin_sha256")):
        check_hash(path, snapshot[key])
    if reviewed_snapshot() != snapshot:
        raise ValueError("Phase 11 review pin changed.")


def check_inventory(folder, manifest, expected):
    hashes = manifest["outputs_sha256"]
    if set(hashes) != expected:
        raise ValueError("Unexpected output inventory.")
    for filename in sorted(expected):
        check_hash(Path(folder) / filename, hashes[filename])


def verify_reference(phase10_dir, phase9_dir, root=ROOT):
    """Checks exact aggregate references and source bytes; no data loading or inference."""
    a, b = Path(phase10_dir), Path(phase9_dir)
    root = Path(root)
    check_hash(a / "manifest.json", PHASE10_SHA)
    check_hash(b / "manifest.json", PHASE9_SHA)
    m, old = read_json(a / "manifest.json"), read_json(b / "manifest.json")
    check_inventory(a, m, P10_FILES)
    check_inventory(b, old, P9_FILES)
    if (m["phase"] != "10" or m["phase9_manifest_sha256"] != PHASE9_SHA
            or m["phase9_audit_sha256"] != old["reviewed_audit_sha256"]
            or m["cohorts"] != old["cohorts"] or m["release"] != old["release"]
            or m["versions"] != old["versions"] or m["seeds"] != list(SEEDS)
            or m["fits_completed"] != 10 or m["test_evaluations"] != 40
            or not m["seed_42_replay_verified"] or m["test_tuning"]
            or not m["training_run"] or not m["predictions_run"]
            or m["embedded_urls_visited"] or m["raw_predictions_retained"]
            or m["model_binaries_retained"]):
        raise ValueError("Original Phase 10 run record differs.")
    for name, hash_ in (("phishguard/phase10.py", m["code_sha256"]),
                        ("docs/PROTOCOL_PHASE10.md", m["protocol_sha256"]),
                        ("phishguard/phase9_evaluate.py", m["phase9_code_sha256"]),
                        ("docs/PROTOCOL_PHASE9_2.md", old["protocol_sha256"])):
        check_hash(root / name, hash_)
    if old["evaluation_code_sha256"] != m["phase9_code_sha256"]:
        raise ValueError("Phase 9 code reference differs.")
    for name, hash_ in old["prior_code_sha256"].items():
        check_hash(root / "phishguard" / name, hash_)
    check_hash(a / "freeze_before_tests.json", m["freeze_sha256"])
    check_hash(b / "freeze_before_tests.json", old["freeze_sha256"])
    frozen = read_json(a / "freeze_before_tests.json")
    if (not frozen["all_models_frozen"] or frozen["test_predictions_run"]
            or frozen["seeds"] != list(SEEDS) or frozen["representation"] != REP
            or set(frozen["thresholds"]) != set(map(str, SEEDS))):
        raise ValueError("Original Phase 10 freeze record differs.")
    return m, frozen


def compare_tables(actual, expected, keys, counts, rates=(), ranks=()):
    """Strict unique keyed comparison; counts exact, numerical tolerances as Phase 10."""
    if (len(actual) != len(expected) or actual.duplicated(keys).any()
            or expected.duplicated(keys).any()):
        raise ValueError("Replay table row inventory differs.")
    a, b = (x.set_index(keys).sort_index() for x in (actual, expected))
    if not a.index.equals(b.index):
        raise ValueError("Replay table keys differ.")
    for col in counts:
        if not np.array_equal(a[col].to_numpy(), b[col].to_numpy()):
            raise ValueError("Replay count differs: " + col)
    for col, tol in [(c, 1e-12) for c in rates] + [(c, 1e-6) for c in ranks]:
        if not np.allclose(a[col], b[col], atol=tol, rtol=0):
            raise ValueError("Replay numeric value differs: " + col)


def check_freeze(new, original):
    # Compare structures, not regenerated line endings.
    if {k: v for k, v in new.items() if k != "thresholds"} != {
            k: v for k, v in original.items() if k != "thresholds"}:
        raise ValueError("Replay freeze structure differs.")
    if set(new["thresholds"]) != set(map(str, SEEDS)):
        raise ValueError("Replay seed inventory differs.")
    for seed in SEEDS:
        a, b = new["thresholds"][str(seed)], original["thresholds"][str(seed)]
        if set(a) != set(POLICIES) or set(b) != set(POLICIES):
            raise ValueError("Replay policy inventory differs.")
        for policy in POLICIES:
            if not math.isclose(a[policy], b[policy], abs_tol=1e-12, rel_tol=0):
                raise ValueError("Replay threshold differs.")


def class_diagnostics(y, domains, flagged, period, policy):
    """Input decisions shape (URL rows, 10 seeds); only class-level aggregates leave RAM.

    A class-domain group is a registrable domain restricted to one actual class.
    No model, domain, sample, score or individual error vector is exported.
    """
    y, domains, flagged = np.asarray(y), np.asarray(domains), np.asarray(flagged)
    n = len(y)
    if (y.ndim != 1 or domains.shape != y.shape or flagged.shape != (n, len(SEEDS))
            or flagged.dtype != np.bool_ or set(y.tolist()) != {0, 1}):
        raise ValueError("Invalid diagnostic input shapes or classes.")
    if pd.isna(domains).any() or any(not isinstance(d, str) or not d for d in domains):
        raise ValueError("Missing diagnostic domain.")
    summary, seed_rows, agreement = [], [], []
    for cls in (0, 1):
        mask = y == cls
        decisions = flagged[mask]
        errors = decisions if cls == 0 else ~decisions
        groups, unique = pd.factorize(domains[mask], sort=True)
        d, n_cls = len(unique), int(mask.sum())
        sizes = np.bincount(groups, minlength=d)
        vote_errors = errors.sum(axis=1)
        persistent = vote_errors == len(SEEDS)
        always_correct = vote_errors == 0
        mixed = ~(persistent | always_correct)
        persistent_groups = np.bincount(groups, weights=persistent, minlength=d).astype(np.int64)
        per_seed_micro, per_seed_macro = [], []
        ident = dict(period=period, policy=policy, class_label=cls)
        for j, seed in enumerate(SEEDS):
            counts = np.bincount(groups, weights=errors[:, j], minlength=d).astype(np.int64)
            micro, macro = float(errors[:, j].mean()), float((counts / sizes).mean())
            per_seed_micro.append(micro)
            per_seed_macro.append(macro)
            seed_rows.append(dict(**ident, seed=seed, rows=n_cls, class_domains=d,
                                  error_rows=int(counts.sum()), url_error_rate=micro,
                                  equal_domain_error_rate=macro, macro_minus_micro=macro-micro))
        total_persistent = int(persistent.sum())
        top_k = max(1, math.ceil(d * .01))
        top_share = (float(np.sort(persistent_groups)[-top_k:].sum() / total_persistent)
                     if total_persistent else None)
        summary.append(dict(**ident, rows=n_cls, class_domains=d,
                            mean_url_error_rate=float(np.mean(per_seed_micro)),
                            mean_equal_domain_error_rate=float(np.mean(per_seed_macro)),
                            mean_macro_minus_micro=float(np.mean(np.subtract(per_seed_macro, per_seed_micro))),
                            persistent_error_rows=total_persistent,
                            persistent_url_error_rate=float(persistent.mean()),
                            persistent_equal_domain_error_rate=float((persistent_groups/sizes).mean()),
                            always_correct_rows=int(always_correct.sum()),
                            mixed_rows=int(mixed.sum()),
                            mixed_url_share=float(mixed.mean()),
                            class_domains_any_persistent_error=int((persistent_groups > 0).sum()),
                            class_domains_all_rows_persistent_error=int((persistent_groups == sizes).sum()),
                            single_row_class_domains=int((sizes == 1).sum()),
                            anonymous_top_1pct_domain_count=top_k,
                            anonymous_top_1pct_largest_domain_url_share=float(np.sort(sizes)[-top_k:].sum()/n_cls),
                            anonymous_top_1pct_persistent_error_share=top_share))
        votes = decisions.sum(axis=1)
        agreement.append(dict(**ident, rows=n_cls,
                              unanimously_not_flagged=int((votes == 0).sum()),
                              unanimously_flagged=int((votes == len(SEEDS)).sum()),
                              mixed_decision_rows=int(mixed.sum()),
                              mixed_decision_share=float(mixed.mean())))
    return summary, seed_rows, agreement


def check_diagnostics(summary, seeds, metrics, agreement):
    for row in summary.itertuples(index=False):
        select = ((seeds.period == row.period) & (seeds.policy == row.policy)
                  & (seeds.class_label == row.class_label))
        s = seeds[select].set_index("seed")
        m = metrics[(metrics.period == row.period) & (metrics.policy == row.policy)].set_index("seed")
        a = agreement[(agreement.period == row.period) & (agreement.policy == row.policy)
                      & (agreement.class_label == row.class_label)].iloc[0]
        if len(s) != 10 or set(s.index) != set(SEEDS):
            raise ValueError("Diagnostic seed inventory differs.")
        error_count = "fp" if row.class_label == 0 else "fn"
        if (not np.array_equal(s.loc[list(SEEDS), "error_rows"], m.loc[list(SEEDS), error_count])
                or row.persistent_error_rows != a["unanimously_flagged" if row.class_label == 0
                                                 else "unanimously_not_flagged"]
                or row.persistent_error_rows + row.always_correct_rows + row.mixed_rows != row.rows
                or not 0 <= row.class_domains_all_rows_persistent_error <= row.class_domains_any_persistent_error <= row.class_domains
                or not 0 <= row.single_row_class_domains <= row.class_domains
                or row.anonymous_top_1pct_domain_count != max(1, math.ceil(.01 * row.class_domains))
                or not 0 < row.anonymous_top_1pct_largest_domain_url_share <= 1
                or not 0 <= row.persistent_equal_domain_error_rate <= row.mean_equal_domain_error_rate + 1e-12
                or not 0 <= row.persistent_url_error_rate <= row.mean_url_error_rate + 1e-12):
            raise ValueError("Diagnostic aggregate conservation failed.")


def plot(summary, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8), sharey=True)
    labels = ["Early / benign", "Early / phishing", "Late / benign", "Late / phishing"]
    x = np.arange(4)
    for ax, policy in zip(axes, POLICIES):
        s = summary[summary.policy == policy].set_index(["period", "class_label"])
        s = s.loc[[(p, c) for p in PERIODS for c in (0, 1)]]
        ax.barh(x-.23, s.mean_url_error_rate, .21, label="URL-weighted mean", color="#286D9C")
        ax.barh(x, s.mean_equal_domain_error_rate, .21, label="Equal-domain mean", color="#CA8540")
        ax.barh(x+.23, s.persistent_url_error_rate, .21, label="All 10 wrong (URLs)", color="#818C98")
        ax.set(xlim=(0, 1), yticks=x, yticklabels=labels,
               title=policy.replace("_", " "), xlabel="Error rate (benign FPR / phishing FNR)")
        ax.grid(axis="x", alpha=.2); ax.legend(loc="lower right", fontsize=8)
    axes[0].invert_yaxis()
    fig.suptitle("Phase 11 — retrospective error burden, same ten seeds and fixed test cohorts")
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def finalize(dest):
    """Retry only the final directory rename after checking the completed artifact."""
    dest = Path(dest)
    partial = dest.with_name(dest.name + ".partial")
    m = read_json(partial / "manifest.json")
    snapshot = reviewed_snapshot()
    if (m.get("phase") != "11" or m.get("phase10_manifest_sha256") != PHASE10_SHA
            or not m.get("all_phase10_replay_checks_passed")
            or m.get("phase9_manifest_sha256") != PHASE9_SHA
            or m.get("calibration_replay_rows") != 20 or m.get("test_replay_rows") != 40
            or m.get("agreement_replay_rows") != 8 or m.get("fits_completed") != 10
            or m.get("test_tuning") is not False or m.get("embedded_urls_visited") is not False
            or m.get("freeze_sha256") != m.get("outputs_sha256", {}).get("freeze_before_tests.json")
            or any(m.get(k) != v for k, v in snapshot.items())):
        raise ValueError("Incomplete Phase 11 manifest.")
    check_inventory(partial, m, OUTPUTS)
    if read_json(partial/"freeze_before_tests.json").get("reviewed_execution") != snapshot:
        raise ValueError("Incomplete Phase 11 freeze evidence.")
    if set(p.name for p in partial.iterdir()) != OUTPUTS | {"manifest.json"}:
        raise ValueError("Unexpected Phase 11 partial directory contents.")
    for delay in (0, .5, 1, 2, 4):
        if dest.exists():
            raise FileExistsError("Existing output; preserve it.")
        time.sleep(delay)
        check_snapshot(snapshot)
        check_inventory(partial, m, OUTPUTS)
        try:
            partial.rename(dest)
            return
        except PermissionError:
            pass
    raise PermissionError("Directory rename blocked; complete partial results preserved.")


def evaluate(args, ref, old_freeze, *, helpers=None):
    # Capture the reviewed code/protocol before importing training dependencies
    # or reading any cohort. Explicit helper injection is only for synthetic tests.
    snapshot = reviewed_snapshot()
    if helpers is None:
        from . import phase10 as p10, phase9_evaluate as prev, phase5 as p5, phase6 as p6
    else:
        p10, prev, p5, p6 = helpers

    start = time.perf_counter()
    dest, tmp = p5.destination(args.out)
    reference, _, _, _ = p10.verify_reference(args.phase9_dir)
    roles, audit = prev.load_reviewed(args.data_dir, args.audit_dir, args.original_dir, args.phase8_dir, start)
    if any(ref[k] != audit[k] or ref[k] != reference[k] for k in ("release", "cohorts", "versions")):
        raise ValueError("Reconstructed reference cohorts or versions differ.")
    check_snapshot(snapshot)
    tmp.mkdir(parents=True)
    freeze_path = tmp / "freeze_before_tests.json"
    write_json(freeze_path, {"reviewed_execution": snapshot,
                             "phase10_reference": PHASE10_SHA,
                             "status": "before_development_replay",
                             "test_predictions_run": False})
    # Phase 10 actually writes only a freeze record. Isolate it so a future
    # helper output cannot unexpectedly leak into the final output inventory.
    scratch = tmp / "development_replay"
    scratch.mkdir()
    models, frozen, cal = p10.fit_and_freeze(roles["fit"], roles["calibration"], scratch, start)
    helper_freeze = scratch / "freeze_before_tests.json"
    if set(x.name for x in scratch.iterdir()) != {"freeze_before_tests.json"}:
        raise ValueError("Unexpected development replay artifacts; preserve scratch.")
    if read_json(helper_freeze) != frozen:
        raise ValueError("Replay helper freeze differs from returned record.")
    if set(models) != set(SEEDS):
        raise ValueError("Replay model seed inventory differs.")
    check_freeze(frozen, old_freeze)
    folder = Path(args.reference)
    cal_old = pd.read_csv(folder / "calibration_metrics.csv", float_precision="round_trip")
    keys = ["seed", "representation", "policy"]
    compare_tables(cal, cal_old, keys, COUNTS, RATE_FIELDS, RANK_FIELDS)
    # Freeze exact previously recorded thresholds, without recalibrating on test rows.
    check_snapshot(snapshot)
    write_json(freeze_path, {"reviewed_execution": snapshot,
                             "phase10_reference": PHASE10_SHA,
                             "status": "all_development_replays_verified",
                             "helper_freeze_sha256": digest(helper_freeze),
                             "replayed_development": frozen,
                             "frozen_prior_thresholds": old_freeze["thresholds"],
                             "test_predictions_run": False})
    freeze_sha = digest(freeze_path)
    # The duplicate, known aggregate helper freeze is now recorded in the
    # final freeze. Remove only this duplicate; leave unexpected files intact.
    helper_freeze.unlink()
    scratch.rmdir()
    print("All 20 calibration rows replayed. Original ten models/thresholds checked; thresholds frozen.", flush=True)
    summaries, seed_rows, all_agreement, metric_rows = [], [], [], []
    for period in PERIODS:
        p5.log("Phase 11 diagnostics on " + period, start)
        t = roles[period]
        y = t.y.to_numpy()
        X = p5.representation_matrix(t.url, REP)
        if list(X.columns) != old_freeze["features"]:
            raise ValueError("Replay feature schema differs.")
        scores = np.column_stack([models[s].predict_proba(X)[:, 1] for s in SEEDS])
        if not np.isfinite(scores).all() or ((scores < 0) | (scores > 1)).any():
            raise ValueError("Invalid replay scores.")
        for policy in POLICIES:
            thresholds = np.array([old_freeze["thresholds"][str(s)][policy] for s in SEEDS])
            decisions = scores >= thresholds
            for i, seed in enumerate(SEEDS):
                metric_rows.append(dict(period=period, seed=seed, representation=REP, policy=policy,
                                        threshold=thresholds[i], **p6.measurements(y, scores[:, i], thresholds[i])))
            a, b, c = class_diagnostics(y, t.domain.to_numpy(), decisions, period, policy)
            summaries.extend(a); seed_rows.extend(b); all_agreement.extend(c)
        del X, scores, decisions
    del models
    metrics, votes, summary, seed_table = map(pd.DataFrame, (metric_rows, all_agreement, summaries, seed_rows))
    compare_tables(metrics, pd.read_csv(folder/"seed_metrics.csv", float_precision="round_trip"),
                   ["period", *keys], COUNTS, RATE_FIELDS, RANK_FIELDS)
    compare_tables(votes, pd.read_csv(folder/"decision_agreement.csv", float_precision="round_trip"),
                   ["period", "policy", "class_label"], AGREEMENT_COUNTS, ("mixed_decision_share",))
    check_diagnostics(summary, seed_table, metrics, votes)
    # Class-domain denominators must match the previously reviewed cohort.
    cohorts = {r["role"]: r for r in audit["cohorts"]}
    for row in summary.itertuples(index=False):
        prefix = "benign" if row.class_label == 0 else "phishing"
        cohort = cohorts[row.period]
        if row.rows != cohort[prefix + "_rows"] or row.class_domains != cohort[prefix + "_domains"]:
            raise ValueError("Class/domain denominator differs from reviewed audit.")
    print("40 test metrics and 8 decision-agreement rows match Phase 10. Diagnostics conserved.", flush=True)
    for frame, name in ((cal, "calibration_replay.csv"), (metrics, "seed_replay_metrics.csv"),
                        (votes, "agreement_replay.csv"), (seed_table, "seed_domain_rates.csv"),
                        (summary, "domain_error_summary.csv")):
        frame.to_csv(tmp / name, index=False)
    primary_rows = [r for r in summaries if r["policy"] == "calibrated_cap"]
    primary = {"primary_representation": REP, "primary_policy": "calibrated_cap",
               "seed_count": len(SEEDS), "target_rows": sum(cohorts[p]["rows"] for p in PERIODS),
               "all_phase10_replay_checks_passed": True, "class_error": primary_rows,
               "interpretation": "Retrospective class-specific URL and equal-domain error burden; not a new independent test, ensemble, causal analysis, or deployment guarantee."}
    write_json(tmp / "primary_result.json", primary)
    plot(summary, tmp / "comparison.png")
    check_hash(freeze_path, freeze_sha)
    check_snapshot(snapshot)
    manifest = {"phase": "11", "scope": "retrospective aggregate error-burden analysis",
                "phase10_manifest_sha256": PHASE10_SHA, "phase9_manifest_sha256": PHASE9_SHA,
                "phase9_audit_sha256": ref["phase9_audit_sha256"],
                **snapshot,
                "freeze_sha256": freeze_sha, "release": ref["release"], "cohorts": ref["cohorts"],
                "versions": ref["versions"], "python": platform.python_version(), "seeds": list(SEEDS),
                "fits_completed": 10, "calibration_replay_rows": len(cal), "test_replay_rows": len(metrics),
                "agreement_replay_rows": len(votes), "all_phase10_replay_checks_passed": True,
                "training_run": True, "predictions_run": True,
                "test_tuning": False, "embedded_urls_visited": False,
                "raw_predictions_retained": False, "model_binaries_retained": False,
                "outputs_sha256": {name: digest(tmp/name) for name in sorted(OUTPUTS)}}
    write_json(tmp / "manifest.json", manifest)
    finalize(dest)
    print(f"Finished: {dest}. Aggregate-only results.", flush=True)
    print(json.dumps(primary, indent=2, allow_nan=False), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["verify", "evaluate", "finalize"])
    parser.add_argument("--reference", default="results_phase10")
    parser.add_argument("--phase9-dir", default="results_phase9_2")
    parser.add_argument("--data-dir", default="data/phreshphish")
    parser.add_argument("--audit-dir", default="results_phase9_1_audit")
    parser.add_argument("--original-dir", default="results_phase9_audit")
    parser.add_argument("--phase8-dir", default="results_phase8")
    parser.add_argument("--out", default="results_phase11")
    parser.add_argument("--accept-retrospective", action="store_true",
                        help="Acknowledge the already-scored cohorts and reviewed protocol.")
    args = parser.parse_args()
    try:
        snapshot = reviewed_snapshot()
        print("Phase 11 v1.1 reviewed code and protocol hashes verified.", flush=True)
        ref, frozen = verify_reference(args.reference, args.phase9_dir)
        print("Original Phase 10 and Phase 9.2 artifacts: 18 output hashes, source and protocol verified.", flush=True)
        if args.command == "verify":
            print(json.dumps(snapshot, indent=2), flush=True)
            print("No dataset loaded, training or predictions. Review Phase 11 protocol before evaluation.", flush=True)
        elif args.command == "finalize":
            finalize(args.out)
            print("Completed aggregate directory verified and renamed. No new training or inference.", flush=True)
        else:
            if not args.accept_retrospective:
                print("STOPPED: Review protocol and pass --accept-retrospective before evaluation.", file=sys.stderr)
                return 1
            evaluate(args, ref, frozen)
    except FileExistsError:
        print("STOPPED: Existing final or partial output. Preserve it.", file=sys.stderr)
        return 1
    except PermissionError:
        print("STOPPED: PermissionError. Preserve files; report last stage. If all outputs exist, use finalize.", file=sys.stderr)
        return 1
    except Exception as exc:
        # Never print unreviewed exception payloads that could contain raw URL text.
        safe = ("Hash changed:", "Unexpected output inventory.", "Replay ", "Original Phase ",
                "Phase 9 code reference", "Class/domain denominator", "Diagnostic aggregate",
                "Incomplete Phase 11", "Unexpected Phase 11", "Reconstructed reference",
                "Phase 11 review pin", "Unexpected development replay artifacts;",
                "Invalid diagnostic input shapes or classes.", "Missing diagnostic domain.",
                "Invalid replay scores.")
        detail = str(exc) if isinstance(exc, ValueError) and str(exc).startswith(safe) else type(exc).__name__
        print(f"STOPPED: {detail} Preserve files and report last stage.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
