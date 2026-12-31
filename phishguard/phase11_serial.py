"""Phase 11.2: separately specified retrospective serial-inference error analysis."""
import argparse
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import phase11 as p11, phase11_numeric as nd

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT/"docs"/"PROTOCOL_PHASE11_2.md"
PIN = ROOT/"docs"/"PHASE11_2_PIN.json"
DIAGNOSTIC_SHA = "a7f2a842dd2d9ce26548fa4130b2e8d8a0fd710f12b1d075b5af19249df792f6"
OUTPUTS = {"freeze_before_tests.json","calibration_metrics.csv","seed_metrics.csv",
           "decision_agreement.csv","seed_domain_rates.csv","domain_error_summary.csv",
           "serial_repeat_checks.csv","historical_comparison.csv","primary_result.json","comparison.png"}


def snapshot():
    a={"code_sha256":p11.digest(__file__),"protocol_sha256":p11.digest(PROTOCOL),
       "pin_sha256":p11.digest(PIN)}
    if p11.read_json(PIN)!={"phase":"11.2","code_sha256":a["code_sha256"],
                             "protocol_sha256":a["protocol_sha256"],
                             "diagnostic_manifest_sha256":DIAGNOSTIC_SHA}:
        raise ValueError("Phase 11.2 pin mismatch.")
    return a


def verify_diagnostic(folder, reference):
    folder=Path(folder)
    p11.check_hash(folder/"manifest.json",DIAGNOSTIC_SHA)
    m=p11.read_json(folder/"manifest.json")
    p11.check_inventory(folder,m,nd.OUTPUTS)
    if (m["phase"]!="11D" or m["phase10_manifest_sha256"]!=p11.PHASE10_SHA
            or m["phase11_reviewed_snapshot"]!=p11.reviewed_snapshot()
            or any(m[k]!=v for k,v in nd.snapshot().items())
            or any(m[k]!=reference[k] for k in ("versions","cohorts","release"))
            or m["test_predictions_run"] or m["test_tuning"] or not m["training_run"]
            or m["fits"]!=10 or m["raw_scores_retained"] or m["models_retained"]):
        raise ValueError("Diagnostic manifest differs.")
    result=p11.read_json(folder/"primary_result.json")
    serial=result["same_forest_prediction_comparisons"]["serial_1_vs_serial_2"]
    if serial!={"seeds_with_different_scores":0,"seeds_with_different_calibrated_decisions":0,
                 "max_absolute_score_difference":0.0}:
        raise ValueError("Reviewed serial diagnostic differs.")
    return m,result


def serial_scores(model,X):
    """Repeat predictions twice on the same model, requiring exact numerical equality."""
    if model.n_jobs!=1:
        raise ValueError("Serial inference requires n_jobs=1.")
    a=np.asarray(model.predict_proba(X)[:,1],float).copy()
    b=np.asarray(model.predict_proba(X)[:,1],float).copy()
    if (a.shape!=(len(X),) or not np.isfinite(a).all() or ((a<0)|(a>1)).any()
            or not np.array_equal(a,b)):
        raise ValueError("Serial repeat equality failed.")
    return a


def history_deltas(new,old,keys):
    """Descriptive new minus old; never a replay acceptance or selection test."""
    if len(new)!=len(old) or new.duplicated(keys).any() or old.duplicated(keys).any():
        raise ValueError("Historical comparison keys differ.")
    a,b=(x.set_index(keys).sort_index() for x in (new,old))
    if not a.index.equals(b.index): raise ValueError("Historical comparison keys differ.")
    rows=[]
    for key in a.index:
        ident=dict(zip(keys,key if isinstance(key,tuple) else (key,)))
        x,y=a.loc[key],b.loc[key]
        if x["rows"]!=y["rows"] or x["phishing_rows"]!=y["phishing_rows"]:
            raise ValueError("Historical comparison denominators differ.")
        rows.append({**ident, **{k+"_delta":int(x[k])-int(y[k]) for k in p11.COUNTS},
                     **{k+"_delta":float(x[k])-float(y[k]) for k in (*p11.RATE_FIELDS,*p11.RANK_FIELDS)}})
    return rows


def fit_serial(fit,cal,old_freeze,p5,p6,p9,start):
    if (set(fit.y)!={0,1} or set(cal.y)!={0,1} or fit.date.max()>=cal.date.min()
            or any(set(fit[k])&set(cal[k]) for k in p9.KEYS)
            or p9.row_digest(fit)!=old_freeze["fit_row_digest"]
            or p9.row_digest(cal)!=old_freeze["calibration_row_digest"]):
        raise ValueError("Development membership differs.")
    X=p5.representation_matrix(fit.url,p11.REP)
    cX=p5.representation_matrix(cal.url,p11.REP)
    if list(X.columns)!=old_freeze["features"] or list(cX.columns)!=old_freeze["features"]:
        raise ValueError("Development feature schema differs.")
    y,cy=fit.y.to_numpy(),cal.y.to_numpy()
    weights=p5.fit_weights(y,np.repeat("phreshphish",len(y)))
    models,thresholds,cal_rows,repeats={},{},[],[]
    for i,seed in enumerate(p11.SEEDS,1):
        p5.log(f"Serial protocol development fit {i}/10; seed {seed}",start)
        model=p5.forest().set_params(random_state=seed)
        if model.n_jobs!=-1:
            raise ValueError("Original training configuration differs.")
        model.fit(X,y,sample_weight=weights)
        if list(model.classes_)!=[0,1]: raise ValueError("Unexpected model classes.")
        model.set_params(n_jobs=1)
        score=serial_scores(model,cX)
        ts={"fixed_0_5":.5,"calibrated_cap":p6.threshold_for_cap(score[cy==0],p9.CAP)}
        for policy,t in ts.items():
            row=p6.measurements(cy,score,t)
            if policy=="calibrated_cap" and row["fpr"]>p9.CAP:
                raise ValueError("Serial calibration cap failed.")
            cal_rows.append(dict(seed=seed,representation=p11.REP,policy=policy,threshold=t,**row))
        repeats.append(dict(cohort="calibration",seed=seed,rows=len(cy),exact_same_model_score_repeat=True))
        thresholds[str(seed)]=ts
        models[seed]=model
    return models,thresholds,cal_rows,repeats


def evaluate(args,reference,old_freeze,diagnostic,initial,*,helpers=None):
    if helpers is None:
        from . import phase9_evaluate as prev, phase9 as p9, phase5 as p5, phase6 as p6
    else:
        prev,p9,p5,p6=helpers
    if snapshot()!=initial: raise ValueError("Phase 11.2 source changed.")
    start=time.perf_counter()
    dest,tmp=p5.destination(args.out)
    roles,audit=prev.load_reviewed(args.data_dir,args.audit_dir,args.original_dir,args.phase8_dir,start)
    if any(reference[k]!=audit[k] for k in ("release","cohorts","versions")):
        raise ValueError("Reconstructed cohorts differ.")
    if snapshot()!=initial: raise ValueError("Phase 11.2 source changed.")
    tmp.mkdir(parents=True)
    freeze_path=tmp/"freeze_before_tests.json"
    p11.write_json(freeze_path,{"phase":"11.2","reviewed_execution":initial,"status":"before_development_fit","test_predictions_run":False})
    models,thresholds,cal_rows,repeats=fit_serial(roles["fit"],roles["calibration"],old_freeze,p5,p6,p9,start)
    if snapshot()!=initial: raise ValueError("Phase 11.2 source changed.")
    freeze={"phase":"11.2","reviewed_execution":initial,"status":"all_serial_thresholds_frozen",
            "phase10_manifest_sha256":p11.PHASE10_SHA,"diagnostic_manifest_sha256":DIAGNOSTIC_SHA,
            "representation":p11.REP,"seeds":list(p11.SEEDS),
            "fit_row_digest":old_freeze["fit_row_digest"],"calibration_row_digest":old_freeze["calibration_row_digest"],
            "features":old_freeze["features"],"training_forest_parameters":old_freeze["forest_parameters"],
            "inference_n_jobs":1,"thresholds":thresholds,"test_predictions_run":False}
    p11.write_json(freeze_path,freeze)
    freeze_sha=p11.digest(freeze_path)
    print("All ten serial calibration repeats exact; thresholds frozen before scoring.",flush=True)
    metrics,summaries,seed_rates,agreement=[],[],[],[]
    for period in p11.PERIODS:
        p5.log("Serial retrospective inference on "+period,start)
        t=roles[period]; y=t.y.to_numpy()
        X=p5.representation_matrix(t.url,p11.REP)
        if list(X.columns)!=freeze["features"]: raise ValueError("Test feature schema differs.")
        cols=[]
        for seed in p11.SEEDS:
            cols.append(serial_scores(models[seed],X))
            repeats.append(dict(cohort=period,seed=seed,rows=len(y),exact_same_model_score_repeat=True))
        scores=np.column_stack(cols)
        del cols,X
        for policy in p11.POLICIES:
            ts=np.array([thresholds[str(seed)][policy] for seed in p11.SEEDS])
            decisions=scores>=ts
            for j,seed in enumerate(p11.SEEDS):
                metrics.append(dict(period=period,seed=seed,representation=p11.REP,policy=policy,
                                    threshold=ts[j],**p6.measurements(y,scores[:,j],ts[j])))
            a,b,c=p11.class_diagnostics(y,t.domain.to_numpy(),decisions,period,policy)
            summaries.extend(a);seed_rates.extend(b);agreement.extend(c)
        del scores,decisions
    del models
    cal,mt,summary,sr,ag,rr=map(pd.DataFrame,(cal_rows,metrics,summaries,seed_rates,agreement,repeats))
    if (len(cal),len(mt),len(summary),len(sr),len(ag),len(rr))!=(20,40,8,80,8,30):
        raise ValueError("Serial result inventory differs.")
    p11.check_diagnostics(summary,sr,mt,ag)
    cohorts={r["role"]:r for r in audit["cohorts"]}
    for row in summary.itertuples(index=False):
        prefix="benign" if row.class_label==0 else "phishing"
        if (row.rows!=cohorts[row.period][prefix+"_rows"] or
                row.class_domains!=cohorts[row.period][prefix+"_domains"]):
            raise ValueError("Class-domain denominator differs.")
    for row in rr.itertuples(index=False):
        if row.rows!=cohorts[row.cohort]["rows"]: raise ValueError("Repeat denominator differs.")
    folder=Path(args.reference)
    for name in ("calibration_metrics.csv","seed_metrics.csv"):
        p11.check_hash(folder/name,reference["outputs_sha256"][name])
    keys=["seed","representation","policy"]
    cal_cmp=history_deltas(cal,pd.read_csv(folder/"calibration_metrics.csv",float_precision="round_trip"),keys)
    mt_cmp=history_deltas(mt,pd.read_csv(folder/"seed_metrics.csv",float_precision="round_trip"),["period",*keys])
    compare=pd.DataFrame([dict(cohort="calibration",**r) for r in cal_cmp]+[dict(cohort=r["period"],**r) for r in mt_cmp]).drop(columns=["period"])
    for frame,name in ((cal,"calibration_metrics.csv"),(mt,"seed_metrics.csv"),(summary,"domain_error_summary.csv"),
                       (sr,"seed_domain_rates.csv"),(ag,"decision_agreement.csv"),(rr,"serial_repeat_checks.csv"),
                       (compare,"historical_comparison.csv")):
        frame.to_csv(tmp/name,index=False)
    primary={"phase":"11.2","scope":"retrospective serial-inference error burden; not Phase 11 v1.1 exact replay",
             "original_phase11_replay_remains_failed":True,"independent_new_test":False,
             "primary_representation":p11.REP,"primary_policy":"calibrated_cap","seed_count":10,
             "target_rows":sum(cohorts[p]["rows"] for p in p11.PERIODS),
             "exact_same_model_repeat_checks":30,"test_tuning":False,
             "class_error":[r for r in summaries if r["policy"]=="calibrated_cap"],
             "interpretation":"Serial thresholds calibrated on original development data only; same-fitted-object repeat equality, not independent fit, population validation, or a deployment guarantee."}
    p11.write_json(tmp/"primary_result.json",primary)
    p11.plot(summary,tmp/"comparison.png")
    p11.check_hash(freeze_path,freeze_sha)
    # Recheck code, prior protocol and diagnostic integrity before publishing.
    if snapshot()!=initial: raise ValueError("Phase 11.2 source changed.")
    verify_diagnostic(args.diagnostic_dir,reference)
    manifest={"phase":"11.2",**initial,"diagnostic_manifest_sha256":DIAGNOSTIC_SHA,
              "phase10_manifest_sha256":p11.PHASE10_SHA,"phase9_manifest_sha256":p11.PHASE9_SHA,
              "phase11_reviewed_snapshot":p11.reviewed_snapshot(),"freeze_sha256":freeze_sha,
              "release":reference["release"],"cohorts":reference["cohorts"],"versions":reference["versions"],
              "python":platform.python_version(),"fits":10,"calibration_rows_reported":20,"test_rows_reported":40,
              "repeat_checks":30,"original_phase11_replay_remains_failed":True,
              "test_tuning":False,"training_run":True,"test_predictions_run":True,
              "raw_scores_retained":False,"models_retained":False,"embedded_urls_visited":False,
              "outputs_sha256":{n:p11.digest(tmp/n) for n in sorted(OUTPUTS)}}
    p11.write_json(tmp/"manifest.json",manifest)
    finalize(dest)
    print(f"Finished: {dest}. Phase 11 v1.1 failure preserved.",flush=True)
    print(json.dumps(primary,indent=2,allow_nan=False),flush=True)


def finalize(dest):
    dest=Path(dest);tmp=dest.with_name(dest.name+".partial")
    m=p11.read_json(tmp/"manifest.json")
    if (m.get("phase")!="11.2" or m.get("diagnostic_manifest_sha256")!=DIAGNOSTIC_SHA
            or m.get("phase10_manifest_sha256")!=p11.PHASE10_SHA or m.get("repeat_checks")!=30
            or m.get("test_tuning") is not False or not m.get("original_phase11_replay_remains_failed")
            or any(m.get(k)!=v for k,v in snapshot().items())
            or m.get("freeze_sha256")!=m.get("outputs_sha256",{}).get("freeze_before_tests.json")):
        raise ValueError("Incomplete Phase 11.2 manifest.")
    if set(p.name for p in tmp.iterdir())!=OUTPUTS|{"manifest.json"}:
        raise ValueError("Unexpected Phase 11.2 output inventory.")
    for delay in (0,.5,1,2,4):
        if dest.exists(): raise FileExistsError
        time.sleep(delay)
        p11.check_inventory(tmp,m,OUTPUTS)
        try:
            tmp.rename(dest);return
        except PermissionError: pass
    raise PermissionError


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["verify","evaluate","finalize"])
    parser.add_argument("--reference",default="results_phase10")
    parser.add_argument("--phase9-dir",default="results_phase9_2")
    parser.add_argument("--diagnostic-dir",default="results_phase11_numeric")
    parser.add_argument("--data-dir",default="data/phreshphish")
    parser.add_argument("--audit-dir",default="results_phase9_1_audit")
    parser.add_argument("--original-dir",default="results_phase9_audit")
    parser.add_argument("--phase8-dir",default="results_phase8")
    parser.add_argument("--out",default="results_phase11_2")
    parser.add_argument("--accept-retrospective",action="store_true")
    args=parser.parse_args()
    try:
        initial=snapshot()
        ref,freeze=p11.verify_reference(args.reference,args.phase9_dir)
        _,diagnostic=verify_diagnostic(args.diagnostic_dir,ref)
        print("Phase 11.2 pins, Phase 9/10 originals and Phase 11D artifacts verified.",flush=True)
        if args.command=="verify":
            print(json.dumps(initial,indent=2));print("No datasets loaded, training or predictions.")
        elif args.command=="finalize":
            finalize(args.out);print("Finalized without new training or predictions.")
        else:
            if not args.accept_retrospective:
                print("STOPPED: Read protocol and pass --accept-retrospective.",file=sys.stderr);return 1
            evaluate(args,ref,freeze,diagnostic,initial)
    except FileExistsError:
        print("STOPPED: output exists; preserve files.",file=sys.stderr);return 1
    except PermissionError:
        print("STOPPED: PermissionError; preserve files. If a complete manifest exists use finalize.",file=sys.stderr);return 1
    except Exception as exc:
        safe=("Serial repeat equality failed.","Serial calibration cap failed.","Phase 11.2 source changed.",
              "Hash changed:","Historical comparison","Class-domain denominator","Repeat denominator",
              "Development membership differs.","Unexpected Phase 11.2")
        detail=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(safe) else type(exc).__name__
        print("STOPPED: "+detail+" Preserve files and report last stage.",file=sys.stderr);return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
