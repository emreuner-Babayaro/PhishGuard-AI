"""Phase 9.2 – frozen chronological evaluation, offline and aggregate-only."""
import argparse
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

from . import phase5 as p5, phase6 as p6, phase9 as p9, phase9_revision as rev

ROOT = Path(__file__).parents[1]
PROTOCOL = ROOT / "docs" / "PROTOCOL_PHASE9_2.md"
REVIEWED_SHA = "a95af5d69a7d6beb1b0810a064f319f7019c6ae4e2a61fa7a49d206d14001136"
CODE_HASHES = {
    "phase5.py": "6f042d18e77e0ffe3cfc8465a2fe44c71c695a33c46f52060b8e4f68df0960e2",
    "phase6.py": "4f1e62ed2306574d98c4d018721e516bd8f4b02bc9432fafd9826d147ce93b21",
    "phase9_revision.py": "7a6155e2621977abe82f5351ea947a37fa5f542521161c4e0d0caf6a869b0e34",
}
EXPECTED = {
    "fit": (250892, 157908, 92984, 103071, "fab9da30f488a64d6831095ed79608787f0db8a6df2cccc49725b3465f5e8ac7"),
    "calibration": (20541, 4769, 15772, 15179, "250bac418d25a3b68abd93017b5537ae206fd6209e571b3fca0577828493870e"),
    "early_test": (55357, 27156, 28201, 41577, "4b84e8ab6ac3902eb69eefd90adefe442700f784fec0cb0504119d0d6490e64c"),
    "late_test": (95047, 35365, 59682, 67907, "1ae0f8052b0cf0fd7bcbc55a56a5f6523ec820d53004165c70816958542469c2"),
}
PERIODS = ("early_test", "late_test")
POLICIES = ("fixed_0_5", "calibrated_cap")
CONFIGS = tuple((rep, pol) for rep in p5.REPS for pol in POLICIES)
PRIMARY = CONFIGS.index(("host_lexical", "calibrated_cap"))
DRAWS, BOOT_SEED = 2000, 90742
CI_METRICS = ("fpr", "recall", "f1", "precision", "balanced_accuracy")


def check_reviewed(a):
    if (a["phase"] != "9.1-prep" or a["eligible"] is not True or
            a["training_run"] is not False or a["predictions_run"] is not False or
            a["test_cohorts_unchanged"] is not True or a["original_audit_reproduced"] is not True or
            a["original_audit_sha256"] != rev.ORIGINAL_SHA or
            a["windows"] != [list(w) for w in rev.WINDOWS] or
            a["target_fpr"] != p9.CAP or a["primary_representation"] != p9.PRIMARY):
        raise ValueError("Expected the reviewed eligible pre-inference Phase 9.1 audit.")
    rows = {r["role"]: r for r in a["cohorts"]}
    if set(rows) != set(EXPECTED) or len(a["cohorts"]) != len(EXPECTED):
        raise ValueError("Unexpected cohort identities.")
    for role, expected in EXPECTED.items():
        r = rows[role]
        if r["eligible"] is not True or tuple(r[k] for k in (
              "rows", "benign_rows", "phishing_rows", "domains", "ordered_row_index_sha256")) != expected:
            raise ValueError("Reviewed cohort digest or counts differ.")
    gap = a["gap"]
    if tuple(gap[k] for k in ("raw_rows", "valid_rows", "valid_benign_rows", "valid_phishing_rows")) != (64259, 64259, 0, 64259):
        raise ValueError("Reviewed unused gap differs.")


def load_reviewed(data_dir, audit_dir, original_dir, phase8_dir, start):
    audit_dir = Path(audit_dir)
    if p5.digest(audit_dir/"audit.json") != REVIEWED_SHA:
        raise ValueError("Reviewed Phase 9.1 audit hash differs.")
    a = p9.read_json(audit_dir/"audit.json")
    check_reviewed(a)
    if set(a["output_sha256"]) != rev.CSV_FILES | {"gap.csv"}:
        raise ValueError("Unexpected audit aggregate inventory.")
    for name, sha in a["output_sha256"].items():
        if p5.digest(audit_dir/name) != sha:
            raise ValueError("Reviewed aggregate changed: " + name)
    for name, sha in {**p5.PRIOR_CODE, **CODE_HASHES}.items():
        if p5.digest(ROOT/"phishguard"/name) != sha:
            raise ValueError("Earlier source changed: " + name)
    if p5.digest(rev.PROTOCOL) != a["protocol_sha256"] or p5.digest(rev.__file__) != a["audit_code_sha256"]:
        raise ValueError("Reviewed amendment source or protocol changed.")
    old = rev.verify_original(original_dir)
    if p9.verify_phase8(phase8_dir) != a["previous"] or a["previous"] != old["previous"]:
        raise ValueError("Earlier reference status differs.")
    versions = dict(sklearn=sklearn.__version__, numpy=np.__version__,
                    pandas=pd.__version__, tldextract=tldextract.__version__)
    if versions != p5.PINS or versions != a["versions"] or versions != old["versions"]:
        raise ValueError("Original pinned numerical libraries required.")
    p5.log("1/5 exact reviewed Phase 9.1 and prior source hashes verified", start)
    raw, m, manifest_sha = p9.load_projection(data_dir)
    release = a["release"]
    if (release != old["release"] or manifest_sha != release["download_manifest_sha256"]
        or m["metadata_sha256"] != release["metadata_sha256"] or m["revision"] != rev.REVISION
        or m["revision"] != release["revision"]):
        raise ValueError("Projection differs from reviewed data.")
    good, clean, monthly = p9.normalize_raw(raw)
    p5.log("2/5 rebuilding audited windows and exact ordered memberships", start)
    roles, records, structure, overlaps, original_records, original_structure, original_overlaps, gap = rev.build_revision(good)
    if (clean != a["cleaning"] or clean != old["cleaning"] or
        records != a["cohorts"] or structure != a["structure_shares"] or overlaps != a["overlap"] or
        original_records != old["cohorts"] or original_structure != old["structure_shares"] or
        original_overlaps != old["overlap"] or not all(r["eligible"] for r in records)
        or clean["outside_documented_window_rows"] != 0):
        raise ValueError("Recomputed audit aggregates differ. No model fitting.")
    shared = len(set(roles["early_test"].domain) & set(roles["late_test"].domain))
    if shared != a["early_late_shared_domain_count"] or shared != old["early_late_shared_domain_count"]:
        raise ValueError("Recomputed cross-test domain count differs.")
    gap_record = a["gap"]
    raw_gap = raw.loc[(raw.date >= rev.GAP[0]) & (raw.date < rev.GAP[1])]
    if (len(raw_gap), len(gap), int((gap.y==0).sum()), int((gap.y==1).sum())) != (
        gap_record["raw_rows"], gap_record["valid_rows"], gap_record["valid_benign_rows"], gap_record["valid_phishing_rows"]):
        raise ValueError("Recomputed unused gap differs.")
    del raw, good, gap, monthly
    return roles, a


def fit_and_freeze(fit, cal, tmp, start, factory=p5.forest):
    """No test object is accepted by this routine."""
    if set(fit.y) != {0, 1} or set(cal.y) != {0, 1}:
        raise ValueError("Both classes required for development.")
    if fit.date.max() >= cal.date.min() or any(set(fit[k]) & set(cal[k]) for k in p9.KEYS):
        raise ValueError("Development windows not disjoint.")
    y, cy = fit.y.to_numpy(), cal.y.to_numpy()
    weights = p5.fit_weights(y, np.repeat("phreshphish", len(y)))
    models, frozen, cal_rows, threshold_rows = {}, {}, [], []
    for i, rep in enumerate(p5.REPS, 1):
        p5.log(f"3/5 fit {i}/2: {rep}; only July-September 2024", start)
        X = p5.representation_matrix(fit.url, rep)
        model = factory()
        model.fit(X, y, sample_weight=weights)
        cX = p5.representation_matrix(cal.url, rep)
        if list(X.columns) != list(cX.columns) or list(model.classes_) != [0, 1]:
            raise ValueError("Unexpected development feature/class schema.")
        score = model.predict_proba(cX)[:, 1]
        ts = {"fixed_0_5": .5, "calibrated_cap": p6.threshold_for_cap(score[cy == 0], p9.CAP)}
        frozen[rep] = {"features": list(X.columns), "thresholds": ts,
                       "fit_rows": len(y), "calibration_rows": len(cy), "calibration_benign_rows": int((cy==0).sum())}
        for policy, t in ts.items():
            ident = {"representation": rep, "policy": policy, "threshold": t}
            row = p6.measurements(cy, score, t)
            if policy == "calibrated_cap" and row["fpr"] > p9.CAP:
                raise ValueError("Empirical calibration cap not met.")
            cal_rows.append({**ident, **row})
            threshold_rows.append({**ident, "fit_rows": len(y), "calibration_rows": len(cy)})
        models[rep] = model
        del X, cX, score
    freeze = {"models_frozen": True, "test_predictions_run": False,
              "fit_row_digest": p9.row_digest(fit), "calibration_row_digest": p9.row_digest(cal),
              "forest_parameters": {"n_estimators":100, "min_samples_leaf":2, "random_state":42,
                                    "n_jobs":-1, "class_balanced_sample_weights":True},
              "representations": frozen}
    p5.write_json(tmp/"freeze_before_tests.json", freeze)
    return models, freeze, pd.DataFrame(cal_rows), pd.DataFrame(threshold_rows)


def evaluate_tests(roles, models, frozen, start):
    rows, scores = [], {}
    for period in PERIODS:
        target = roles[period]
        y = target.y.to_numpy()
        scores[period] = {}
        for rep in p5.REPS:
            model = models[rep]
            p5.log(f"4/5 frozen inference: {period}, {rep}", start)
            X = p5.representation_matrix(target.url, rep)
            if list(X.columns) != frozen["representations"][rep]["features"] or list(model.classes_) != [0, 1]:
                raise ValueError("Unexpected test feature/class schema.")
            score = model.predict_proba(X)[:, 1]
            scores[period][rep] = score
            for policy in POLICIES:
                t = frozen["representations"][rep]["thresholds"][policy]
                rows.append({"period": period, "representation": rep, "policy": policy, "threshold": t,
                             **p6.measurements(y, score, t)})
            del X
    return pd.DataFrame(rows), scores


def joint_counts(roles, scores, frozen):
    # Factorize union once, align both time periods on the same domain group axis.
    domains = pd.concat([roles[p].domain for p in PERIODS], ignore_index=True)
    if domains.isna().any() or (domains == "").any():
        raise ValueError("Missing domain group.")
    all_ids, unique = pd.factorize(domains, sort=True)
    n = len(unique)
    out = np.zeros((n, len(PERIODS), len(CONFIGS), 4), dtype=np.int64)
    off = 0
    for i, period in enumerate(PERIODS):
        y = roles[period].y.to_numpy()
        ids = all_ids[off:off+len(y)]
        off += len(y)
        for j, (rep, policy) in enumerate(CONFIGS):
            t = frozen["representations"][rep]["thresholds"][policy]
            s = np.asarray(scores[period][rep], float)
            if s.shape != y.shape or set(y) != {0,1} or not np.isfinite(s).all() or ((s<0)|(s>1)).any():
                raise ValueError("Invalid period scores.")
            code = 2*y.astype(int) + (s >= t).astype(int)
            out[:,i,j,:] = np.bincount(4*ids+code, minlength=4*n).reshape(n,4)
        if not np.all(out[:,i].sum(axis=(0,2)) == len(y)):
            raise ValueError("Incomplete domain counts.")
    return out


def div(a, b):
    a, b = np.broadcast_arrays(np.asarray(a,float), np.asarray(b,float))
    return np.divide(a, b, out=np.zeros_like(a), where=b != 0)


def rates(counts):
    tn, fp, fn, tp = np.moveaxis(np.asarray(counts), -1, 0)
    fpr, recall = div(fp, tn+fp), div(tp, tp+fn)
    return dict(fpr=fpr, recall=recall, f1=div(2*tp,2*tp+fp+fn),
                precision=div(tp,tp+fp), balanced_accuracy=(recall+1-fpr)/2)


def bootstrap(counts, draws=DRAWS, seed=BOOT_SEED, batch=16):
    c = np.asarray(counts)
    if c.ndim != 4 or c.shape[1:] != (2,len(CONFIGS),4) or not len(c) or (c<0).any() or draws<=0 or batch<=0:
        raise ValueError("Invalid bootstrap input.")
    n = len(c)
    rng = np.random.default_rng(seed)
    matrix = c.reshape(n,-1).astype(float)
    prop = np.full(n,1/n)
    valid = []
    for off in range(0,draws,batch):
        w = rng.multinomial(n, prop, size=min(batch,draws-off))
        b = (w @ matrix).reshape(-1,2,len(CONFIGS),4)
        ok = (b[:,:,:, :2].sum(axis=-1)>0).all(axis=(1,2)) & (b[:,:,:,2:].sum(axis=-1)>0).all(axis=(1,2))
        valid.append(b[ok])
    b = np.concatenate(valid)
    if not len(b):
        raise ValueError("No valid domain bootstrap replicates.")
    return b


def interval_tables(counts, boot):
    point, dist = rates(counts.sum(axis=0)), rates(boot)
    intervals, contrasts = [], []
    def stats(val, samples):
        lo, hi = np.quantile(samples,[.025,.975])
        return dict(estimate=float(val),lower_95=float(lo),upper_95=float(hi),valid_draws=len(boot))
    for j,(rep,pol) in enumerate(CONFIGS):
        for m in CI_METRICS:
            for i,p in enumerate(PERIODS):
                intervals.append(dict(period=p,representation=rep,policy=pol,metric=m,
                                  **stats(point[m][i,j],dist[m][:,i,j])))
            contrasts.append(dict(contrast="late_minus_early",representation=rep,policy=pol,metric=m,
                              **stats(point[m][1,j]-point[m][0,j],dist[m][:,1,j]-dist[m][:,0,j])))
    return pd.DataFrame(intervals),pd.DataFrame(contrasts)


def equal_domains(counts):
    rows = []
    for i,period in enumerate(PERIODS):
        for j,(rep,pol) in enumerate(CONFIGS):
            c = counts[:,i,j]
            for name, denom, num in (("fpr",c[:,:2].sum(axis=1),c[:,1]),("recall",c[:,2:].sum(axis=1),c[:,3])):
                ok=denom>0
                rows.append(dict(period=period,representation=rep,policy=pol,metric=name,
                                 class_domains=int(ok.sum()),class_rows=int(denom.sum()),
                                 url_weighted=float(num.sum()/denom.sum()),
                                 equal_domain=float(np.mean(num[ok]/denom[ok]))))
    return pd.DataFrame(rows)


def primary_result(metrics, intervals, contrasts, counts, boot):
    def one(table, period=None, metric=None):
        mask=(table.representation==p9.PRIMARY)&(table.policy=="calibrated_cap")
        if period is not None: mask &= table.period==period
        if metric is not None: mask &= table.metric==metric
        return table.loc[mask].iloc[0].to_dict()
    data={}
    for period in PERIODS:
        row=one(metrics,period)
        data[period] = {"metrics":row, "external_fpr_cap_met":bool(row["fpr"]<=p9.CAP),
                        "intervals": {m:one(intervals,period,m) for m in CI_METRICS}}
    return {"primary_representation":p9.PRIMARY,"primary_policy":"calibrated_cap",
            "calibration_target_fpr":p9.CAP,"union_domains":len(counts),
            "bootstrap_draws":DRAWS,"valid_draws":len(boot),"discarded_draws":DRAWS-len(boot),
            "periods":data,"late_minus_early":{m:one(contrasts,metric=m) for m in CI_METRICS},
            "interpretation":"Retrospective chronological comparison; conditional domain-cluster intervals, not causal drift or deployment guarantees."}


def plot_intervals(ci, path):
    fig, axes = plt.subplots(1,2,figsize=(12,5),sharey=True)
    for ax,m in zip(axes,("fpr","recall")):
        for j,(rep,pol) in enumerate(CONFIGS):
            for i,period in enumerate(PERIODS):
                r=ci[(ci.representation==rep)&(ci.policy==pol)&(ci.period==period)&(ci.metric==m)].iloc[0]
                color=("#236B9B","#C27029")[i]
                ax.plot([r.lower_95,r.upper_95],[j+(i-.5)*.23]*2,color=color)
                ax.scatter(r.estimate,j+(i-.5)*.23,color=color,label=period.replace("_"," ") if j==0 else None)
        if m=="fpr": ax.axvline(p9.CAP,ls="--",color="gray",label="5% calibration target")
        ax.set(title={"fpr":"False-positive rate","recall":"Phishing recall"}[m],xlim=(0,1))
        ax.grid(axis="x",alpha=.2); ax.legend(loc="best",fontsize=8)
    axes[0].set_yticks(range(len(CONFIGS)),[f"{r} / {p}" for r,p in CONFIGS])
    axes[0].invert_yaxis()
    fig.suptitle("Phase 9.2 — frozen temporal tests, conditional 95% domain-cluster intervals")
    fig.tight_layout(); fig.savefig(path,dpi=160,bbox_inches="tight"); plt.close(fig)


def run(data_dir, audit_dir, original_dir, phase8_dir, out):
    start=time.perf_counter()
    dest,tmp=p5.destination(out)
    roles,audit=load_reviewed(data_dir,audit_dir,original_dir,phase8_dir,start)
    tmp.mkdir(parents=True)
    models,frozen,cal,thresholds=fit_and_freeze(roles["fit"],roles["calibration"],tmp,start)
    freeze_sha=p5.digest(tmp/"freeze_before_tests.json")
    metrics,scores=evaluate_tests(roles,models,frozen,start)
    del models
    counts=joint_counts(roles,scores,frozen)
    del scores
    for i,period in enumerate(PERIODS):
        for j,(rep,policy) in enumerate(CONFIGS):
            r=metrics[(metrics.period==period)&(metrics.representation==rep)&(metrics.policy==policy)].iloc[0]
            if tuple(counts[:,i,j,:].sum(axis=0)) != tuple(r[k] for k in ("tn","fp","fn","tp")):
                raise ValueError("Aggregate group counts disagree with test metrics.")
    p5.log("5/5 paired union-domain bootstrap: 2,000 draws",start)
    boot=bootstrap(counts)
    ci,contrasts=interval_tables(counts,boot)
    summary=primary_result(metrics,ci,contrasts,counts,boot)
    for f,name in ((cal,"calibration_metrics.csv"),(thresholds,"thresholds.csv"),(metrics,"metrics.csv"),
                   (equal_domains(counts),"domain_summary.csv"),(ci,"bootstrap_intervals.csv"),
                   (contrasts,"paired_temporal_contrasts.csv")):
        f.to_csv(tmp/name,index=False)
    p5.write_json(tmp/"primary_result.json",summary)
    plot_intervals(ci,tmp/"comparison.png")
    if p5.digest(tmp/"freeze_before_tests.json") != freeze_sha:
        raise ValueError("Frozen threshold record changed.")
    manifest={"phase":"9.2","scope":audit["scope"],"reviewed_audit_sha256":REVIEWED_SHA,
              "original_audit_sha256":rev.ORIGINAL_SHA,"cohorts":audit["cohorts"],"gap":audit["gap"],
              "release":audit["release"],"previous":audit["previous"],"versions":audit["versions"],
              "python":platform.python_version(),"protocol_sha256":p5.digest(PROTOCOL),
              "evaluation_code_sha256":p5.digest(__file__),"prior_code_sha256":{**p5.PRIOR_CODE,**CODE_HASHES},
              "amendment_protocol_sha256":audit["protocol_sha256"],"freeze_sha256":freeze_sha,
              "bootstrap_draws":DRAWS,"bootstrap_seed":BOOT_SEED,"valid_draws":len(boot),
              "fits_completed":2,"test_evaluations":len(metrics),"training_run":True,"predictions_run":True,
              "test_cohorts_unchanged":True,"test_tuning":False,"embedded_urls_visited":False,
              "raw_predictions_retained":False,"model_binaries_retained":False,
              "outputs_sha256":{f.name:p5.digest(f) for f in sorted(tmp.iterdir()) if f.is_file()}}
    p5.write_json(tmp/"manifest.json",manifest)
    tmp.rename(dest)
    print(f"Finished: {dest}. Aggregate-only outputs.",flush=True)
    print((dest/"primary_result.json").read_text(encoding="utf-8"),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["evaluate"])
    parser.add_argument("--data-dir",default="data/phreshphish")
    parser.add_argument("--audit-dir",default="results_phase9_1_audit")
    parser.add_argument("--original-dir",default="results_phase9_audit")
    parser.add_argument("--phase8-dir",default="results_phase8")
    parser.add_argument("--out",default="results_phase9_2")
    args=parser.parse_args()
    try:
        run(args.data_dir,args.audit_dir,args.original_dir,args.phase8_dir,args.out)
    except FileExistsError:
        print("STOPPED: Output or partial output exists. Preserve it.",file=sys.stderr)
        return 1
    except Exception as exc:
        if isinstance(exc,ValueError) and str(exc).startswith(("Reviewed ","Expected ","Unexpected ","Original ","Earlier ","Projection ","Recomputed ","Invalid ","Missing ","No valid ","Both classes ","Development ","Empirical ","Incomplete ","Aggregate ","Frozen ")):
            print(f"STOPPED: {exc}",file=sys.stderr)
        else:
            print(f"STOPPED: {type(exc).__name__}. Preserve audit/output and report the error.",file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
