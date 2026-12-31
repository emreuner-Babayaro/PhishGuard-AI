"""Phase 11D: calibration-only investigation of failed exact replay."""
import argparse
import json
import math
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import phase11 as p11

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT/"docs"/"PROTOCOL_PHASE11_NUMERIC.md"
PIN = ROOT/"docs"/"PHASE11_NUMERIC_PIN.json"
MODES = ("parallel_1", "parallel_2", "serial_1", "serial_2")
PAIRS = (("parallel_1", "parallel_2"), ("serial_1", "serial_2"), ("parallel_1", "serial_1"))
OUTPUTS = {"calibration_mode_metrics.csv", "score_repeat_differences.csv",
           "calibration_threshold_comparison.csv", "primary_result.json"}


def snapshot():
    result = {"code_sha256": p11.digest(__file__), "protocol_sha256": p11.digest(PROTOCOL),
              "pin_sha256": p11.digest(PIN)}
    pin = p11.read_json(PIN)
    if pin != {"code_sha256": result["code_sha256"], "protocol_sha256": result["protocol_sha256"],
               "phase10_manifest_sha256": p11.PHASE10_SHA, "phase": "11D"}:
        raise ValueError("Diagnostic code/protocol pin differs.")
    return result


def failure_evidence(first, second, original):
    first, second = Path(first), Path(second)
    a, b = p11.read_json(first), p11.read_json(second)
    if a["status"] != "all_development_replays_verified" or a["frozen_prior_thresholds"] != original["thresholds"]:
        raise ValueError("First failed freeze record differs.")
    if a["phase10_reference"] != p11.PHASE10_SHA or a["reviewed_execution"] != p11.reviewed_snapshot():
        raise ValueError("First failed freeze review identity differs.")
    p11.check_freeze(a["replayed_development"], original)
    p11.check_freeze(b, original)
    result = {"first_failed_freeze_sha256": p11.digest(first), "second_failed_freeze_sha256": p11.digest(second)}
    for name, value in (("first", a["replayed_development"]), ("second", b)):
        diffs = []
        for seed in p11.SEEDS:
            x = original["thresholds"][str(seed)]["calibrated_cap"]
            z = value["thresholds"][str(seed)]["calibrated_cap"]
            if x != z:
                diffs.append({"seed":seed, "difference":z-x, "one_float_step": z in (math.nextafter(x, -math.inf), math.nextafter(x, math.inf))})
        result[name+"_changed_calibration_thresholds"] = diffs
    return result


def compare_scores(a, b, threshold):
    """Aggregate only. Never retain individual scores or decision differences."""
    a,b=np.asarray(a,float),np.asarray(b,float)
    if (a.ndim != 1 or a.shape != b.shape or not len(a) or not np.isfinite(a).all()
            or not np.isfinite(b).all() or ((a<0)|(a>1)|(b<0)|(b>1)).any()):
        raise ValueError("Invalid diagnostic score vectors.")
    return {"rows":len(a), "different_score_rows":int(np.count_nonzero(a!=b)),
            "max_absolute_score_difference":float(np.max(np.abs(a-b))),
            "different_decision_rows":int(np.count_nonzero((a>=threshold)!=(b>=threshold)))}


def reference_delta(row, expected):
    counts={k+"_delta":int(row[k])-int(expected[k]) for k in p11.COUNTS}
    out = {**counts, "exact_counts_match":all(v==0 for v in counts.values())}
    for k in p11.RANK_FIELDS:
        delta=float(row[k])-float(expected[k])
        out[k+"_delta"]=delta
        out[k+"_within_original_tolerance"]=abs(delta)<=1e-6
    return out


def collect_modes(model, X):
    """Only prediction thread count changes, on the same fitted object."""
    original_jobs = model.n_jobs
    result={}
    try:
        for mode in MODES:
            model.set_params(n_jobs=-1 if mode.startswith("parallel") else 1)
            scores=np.asarray(model.predict_proba(X)[:,1],float).copy()
            if scores.shape != (len(X),) or not np.isfinite(scores).all() or ((scores<0)|(scores>1)).any():
                raise ValueError("Invalid model probability output.")
            result[mode]=scores
    finally:
        model.set_params(n_jobs=original_jobs)
    return result


def diagnose(args, reference, freeze, evidence, pin, *, helpers=None):
    if helpers is None:
        from . import phase9_evaluate as prev, phase9 as p9, phase5 as p5, phase6 as p6
    else:
        prev,p9,p5,p6=helpers
    start=time.perf_counter()
    dest,tmp=p5.destination(args.out)
    roles,audit=prev.load_reviewed(args.data_dir,args.audit_dir,args.original_dir,args.phase8_dir,start)
    if any(reference[k]!=audit[k] for k in ("release","cohorts","versions")):
        raise ValueError("Reconstructed diagnostic cohorts differ.")
    # No test frame is passed to any prediction routine.
    fit,cal=roles["fit"],roles["calibration"]
    del roles
    if (fit.date.max()>=cal.date.min() or any(set(fit[k])&set(cal[k]) for k in p9.KEYS)
            or set(fit.y)!={0,1} or set(cal.y)!={0,1}
            or p9.row_digest(fit)!=freeze["fit_row_digest"] or p9.row_digest(cal)!=freeze["calibration_row_digest"]):
        raise ValueError("Diagnostic development identity differs.")
    if snapshot()!=pin:
        raise ValueError("Diagnostic source changed before fitting.")
    X=p5.representation_matrix(fit.url,p11.REP)
    cX=p5.representation_matrix(cal.url,p11.REP)
    if list(X.columns)!=freeze["features"] or list(cX.columns)!=freeze["features"]:
        raise ValueError("Diagnostic feature schema differs.")
    y,cy=fit.y.to_numpy(),cal.y.to_numpy()
    weights=p5.fit_weights(y,np.repeat("phreshphish",len(y)))
    old_path=Path(args.reference)/"calibration_metrics.csv"
    p11.check_hash(old_path,reference["outputs_sha256"][old_path.name])
    old=pd.read_csv(old_path,float_precision="round_trip").set_index(["seed","policy"])
    if len(old)!=20 or not old.index.is_unique:
        raise ValueError("Unexpected original calibration inventory.")
    tmp.mkdir(parents=True)
    metrics,pairs,thresholds=[],[],[]
    for i,seed in enumerate(p11.SEEDS,1):
        p5.log(f"Calibration-only numerical diagnostic {i}/10; fixed seed {seed}",start)
        model=p5.forest().set_params(random_state=seed)
        model.fit(X,y,sample_weight=weights)
        if list(model.classes_)!=[0,1]:
            raise ValueError("Diagnostic model classes differ.")
        scores=collect_modes(model,cX)
        del model
        for mode in MODES:
            score=scores[mode]
            derived=p6.threshold_for_cap(score[cy==0],p9.CAP)
            original=freeze["thresholds"][str(seed)]["calibrated_cap"]
            thresholds.append({"seed":seed,"mode":mode,"derived_minus_original":derived-original,
                               "exact_threshold_match":derived==original})
            for policy in p11.POLICIES:
                t=freeze["thresholds"][str(seed)][policy]
                row=p6.measurements(cy,score,t)
                metrics.append({"seed":seed,"mode":mode,"policy":policy,**row,
                                **reference_delta(row,old.loc[(seed,policy)])})
        for a,b in PAIRS:
            for policy in p11.POLICIES:
                t=freeze["thresholds"][str(seed)][policy]
                pairs.append({"seed":seed,"comparison":a+"_vs_"+b,"policy":policy,
                              **compare_scores(scores[a],scores[b],t)})
        del scores
    if snapshot()!=pin:
        raise ValueError("Diagnostic source changed during run.")
    for records,name in ((metrics,"calibration_mode_metrics.csv"),(pairs,"score_repeat_differences.csv"),
                         (thresholds,"calibration_threshold_comparison.csv")):
        pd.DataFrame(records).to_csv(tmp/name,index=False)
    pair_summary={}
    for a,b in PAIRS:
        name=a+"_vs_"+b
        x=[r for r in pairs if r["comparison"]==name and r["policy"]=="calibrated_cap"]
        pair_summary[name]={"seeds_with_different_scores":sum(r["different_score_rows"]>0 for r in x),
                            "seeds_with_different_calibrated_decisions":sum(r["different_decision_rows"]>0 for r in x),
                            "max_absolute_score_difference":max(r["max_absolute_score_difference"] for r in x)}
    mode_summary={}
    for mode in MODES:
        x=[r for r in metrics if r["mode"]==mode]
        mode_summary[mode]={"rows_compared":len(x),
                            "exact_count_matches":sum(r["exact_counts_match"] for r in x),
                            "average_precision_within_original_tolerance":sum(r["average_precision_within_original_tolerance"] for r in x),
                            "roc_auc_within_original_tolerance":sum(r["roc_auc_within_original_tolerance"] for r in x)}
    primary={"phase":"11D","scope":"calibration only; failed Phase 11 replay investigation",
             "test_predictions_run":False,"test_tuning":False,"failure_evidence":evidence,
             "same_forest_prediction_comparisons":pair_summary,"original_calibration_comparisons":mode_summary,
             "interpretation":"Thread-count sensitivity is measured on same fitted objects; no mode or threshold selected, no Phase 11 replay gate passed by this diagnostic."}
    p11.write_json(tmp/"primary_result.json",primary)
    manifest={"phase":"11D","phase10_manifest_sha256":p11.PHASE10_SHA,**pin,
              "phase11_reviewed_snapshot":p11.reviewed_snapshot(),"versions":reference["versions"],
              "python":platform.python_version(),"release":reference["release"],"cohorts":reference["cohorts"],
              "training_run":True,"test_predictions_run":False,"test_tuning":False,
              "raw_scores_retained":False,"models_retained":False,"fits":10,
              "outputs_sha256":{n:p11.digest(tmp/n) for n in sorted(OUTPUTS)}}
    p11.write_json(tmp/"manifest.json",manifest)
    finalize(dest)
    print(f"Finished calibration-only diagnostic: {dest}",flush=True)
    print(json.dumps(primary,indent=2,allow_nan=False),flush=True)


def finalize(dest):
    dest=Path(dest)
    tmp=dest.with_name(dest.name+".partial")
    m=p11.read_json(tmp/"manifest.json")
    if (m.get("phase")!="11D" or m.get("phase10_manifest_sha256")!=p11.PHASE10_SHA
            or m.get("test_predictions_run") is not False or m.get("test_tuning") is not False
            or any(m.get(k)!=v for k,v in snapshot().items())):
        raise ValueError("Incomplete diagnostic manifest.")
    if set(x.name for x in tmp.iterdir()) != OUTPUTS|{"manifest.json"}:
        raise ValueError("Unexpected diagnostic output inventory.")
    for delay in (0,.5,1,2,4):
        if dest.exists(): raise FileExistsError
        time.sleep(delay)
        p11.check_inventory(tmp,m,OUTPUTS)
        try:
            tmp.rename(dest)
            return
        except PermissionError:
            continue
    raise PermissionError


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["verify","diagnose","finalize"])
    parser.add_argument("--reference",default="results_phase10")
    parser.add_argument("--phase9-dir",default="results_phase9_2")
    parser.add_argument("--data-dir",default="data/phreshphish")
    parser.add_argument("--audit-dir",default="results_phase9_1_audit")
    parser.add_argument("--original-dir",default="results_phase9_audit")
    parser.add_argument("--phase8-dir",default="results_phase8")
    parser.add_argument("--first-failed",default="results_phase11.partial/freeze_before_tests.json")
    parser.add_argument("--second-failed",default="results_phase11_retry1.partial/development_replay/freeze_before_tests.json")
    parser.add_argument("--out",default="results_phase11_numeric")
    args=parser.parse_args()
    try:
        pin=snapshot()
        p11.reviewed_snapshot()
        ref,freeze=p11.verify_reference(args.reference,args.phase9_dir)
        evidence=failure_evidence(args.first_failed,args.second_failed,freeze)
        print("Phase 11D pins, prior references and both failed freeze records verified.",flush=True)
        if args.command=="verify": print(json.dumps(evidence,indent=2))
        elif args.command=="finalize": finalize(args.out); print("Diagnostic finalized without fitting.")
        else: diagnose(args,ref,freeze,evidence,pin)
    except FileExistsError:
        print("STOPPED: output exists; preserve files.",file=sys.stderr);return 1
    except PermissionError:
        print("STOPPED: PermissionError. Preserve files; if complete manifest exists, use finalize.",file=sys.stderr);return 1
    except Exception as exc:
        print("STOPPED: "+type(exc).__name__+"; preserve files and report last stage.",file=sys.stderr);return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
