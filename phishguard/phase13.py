"""Phase 13: aggregate-only final scientific synthesis; no data, fitting or inference."""
import argparse
import json
import math
import sys
import time
from pathlib import Path

import pandas as pd

from . import phase12b_evaluate as e, phase11 as p11, phase9_evaluate as prev

ROOT=Path(__file__).resolve().parents[1]
PROTOCOL=ROOT/"docs/PROTOCOL_PHASE13.md"
PIN=ROOT/"docs/PHASE13_PIN.json"
EVAL_PIN={"code_sha256":"45d81b9e3a6b5edc453700b6da86f7edd6f306ae4a656535e0d79d7ce15701c8",
          "protocol_sha256":"7bb79708ab9e1805f6ac58a7fa2d873135f10abd3f823e5b5597d5a6fba0a6b2",
          "pin_sha256":"2e1732b843359c68766f214415d6b94e08a9a996aa3d6cebfb796ceeacfef728"}
EXPECTED_COUNTS={"host_rf":(12620,846,1471,2456),"host_hybrid_lr":(10308,3158,770,3157)}
EXPECTED_THRESHOLDS={"host_rf":0.6141367461205752,"host_hybrid_lr":0.3420234316295786}
EXPECTED_BANDS={
    ("host_rf","url_fpr"):(0.06282489232140205,0.05877107253430421,0.06701312113846478),
    ("host_rf","url_recall"):(0.6254138018843901,0.6083454007632112,0.6419278847727868),
    ("host_rf","domain_fpr"):(0.06282489232140205,0.05877107253430421,0.06701312113846478),
    ("host_rf","domain_recall"):(0.6432724252491694,0.6273805821679672,0.6585833932867858),
    ("host_hybrid_lr","url_fpr"):(0.23451656022575376,0.2272892948173322,0.2416611102247204),
    ("host_hybrid_lr","url_recall"):(0.803921568627451,0.789528201269765,0.8180205421691245),
    ("host_hybrid_lr","domain_fpr"):(0.23451656022575376,0.2272892948173322,0.2416611102247204),
    ("host_hybrid_lr","domain_recall"):(0.8154761904761905,0.8027676025294215,0.8279017104036746)}
EXPECTED_DIFF={
    "url_fpr":(0.1716916679043517,0.1637233623350274,0.17943621253537914),
    "url_recall":(0.1785077667430609,0.1635200906556709,0.19401840972621606),
    "domain_fpr":(0.1716916679043517,0.1637233623350274,0.17943621253537914),
    "domain_recall":(0.17220376522702108,0.15842130319678016,0.185960582678306)}
OUTPUTS={"scientific_summary.json","scientific_report.md","model_comparison.csv","evidence_register.json",
         "comparison.png","paired_differences.csv"}

def require(ok,msg):
    if not ok:raise ValueError("Phase 13: "+msg)

def close(a,b,tol=1e-12):
    return isinstance(a,(int,float)) and isinstance(b,(int,float)) and math.isfinite(a) and math.isfinite(b) and abs(a-b)<=tol

def snapshot():
    s={"code_sha256":p11.digest(__file__),"protocol_sha256":p11.digest(PROTOCOL),"pin_sha256":p11.digest(PIN)}
    expected={"phase":"13","code_sha256":s["code_sha256"],"protocol_sha256":s["protocol_sha256"],
              "phase12b_eval_pin":EVAL_PIN,"external_audit_sha256":e.AUDIT_SHA,"addendum_sha256":e.prep.ADDENDUM_SHA}
    require(p11.read_json(PIN)==expected and e.snapshot()==EVAL_PIN,"source, protocol or prior pin differs")
    return s

def metric_counts(r,benign,phish):
    require(all(type(r[k]) is int and r[k]>=0 for k in ("tn","fp","fn","tp")),"invalid confusion counts")
    tn,fp,fn,tp=(r[k] for k in ("tn","fp","fn","tp"))
    require(tn+fp==benign and tp+fn==phish and r["rows"]==benign+phish and r["phishing_rows"]==phish,"class counts differ")
    rec=tp/phish;fpr=fp/benign
    expected={"accuracy":(tn+tp)/(benign+phish),"precision":tp/max(tp+fp,1),"recall":rec,"fpr":fpr,
              "f1":2*tp/max(2*tp+fp+fn,1),"balanced_accuracy":(rec+1-fpr)/2}
    require(all(close(r[k],x) for k,x in expected.items()),"derived confusion metrics differ")
    for k in ("roc_auc","average_precision"):
        require(math.isfinite(r[k]) and 0<=r[k]<=1,"invalid ranking metric")
    return expected

def band(row,bounds=None):
    s,lo,hi=(row[k] for k in ("estimate","lower_95","upper_95"))
    require(all(math.isfinite(x) for x in (s,lo,hi)) and lo<=hi,"invalid bootstrap endpoints")
    if bounds is not None:require(all(close(x,y) for x,y in zip((s,lo,hi),bounds)),"reported bootstrap result differs")
    return s,lo,hi

def check_result(result,audit,freeze,calrows):
    require(result["phase"]=="12B-evaluate" and result["candidate"]==e.MODELS[1] and result["baseline"]==e.MODELS[0],"model identities differ")
    require(result["external_cohort"]==audit["cohorts"][-1] and result["structure_differences"]==audit["absolute_class_structure_differences"],"external cohort differs")
    require(result["thresholds"]==freeze["thresholds"] and set(freeze["thresholds"])==set(e.MODELS)
            and all(close(freeze["thresholds"][k],t) for k,t in EXPECTED_THRESHOLDS.items()),"threshold freeze differs")
    require(freeze["threshold_source"]=="October 2024 benign calibration only" and freeze["ranking_threshold_used"] is False
            and freeze["external_predictions_run"] is False and freeze["seed"]==42,"invalid freeze semantics")
    require(result["bootstrap_draws"]==e.DRAWS and result["valid_draws"]==5000 and result["discarded_draws"]==0
            and result["bootstrap_seed"]==e.BOOT_SEED,"bootstrap draws differ")
    require(result["external_tuning"] is False and result["independent_temporal_validation_claim"] is False,"invalid evaluation claims")
    rows=result["external_metrics"];require(len(rows)==2 and [r["model"] for r in rows]==list(e.MODELS),"external model rows differ")
    require(len(calrows)==2 and [r["model"] for r in calrows]==list(e.MODELS),"calibration model rows differ")
    for r,c in zip(rows,calrows):
        n=r["model"];require(tuple(r[k] for k in ("tn","fp","fn","tp"))==EXPECTED_COUNTS[n],"reported external counts differ")
        metric_counts(r,13466,3927);metric_counts(c,4769,15772)
        require(close(c["threshold"],freeze["thresholds"][n]) and close(r["threshold"],freeze["thresholds"][n])
                and c["fpr"]<=e.CAP,"calibration threshold or cap differs")
        require(close(r["equal_domain_fpr"],r["fpr"]),"single benign URL per domain invariant differs")
    ci={(r["model"],r["metric"]):r for r in result["intervals"]}
    diff={r["metric"]:r for r in result["paired_differences"]}
    require(len(result["intervals"])==len(ci)==8 and set(ci)==set(EXPECTED_BANDS)
            and len(result["paired_differences"])==len(diff)==4 and set(diff)==set(EXPECTED_DIFF),"interval inventory differs")
    columns=dict(url_fpr="fpr",url_recall="recall",domain_fpr="equal_domain_fpr",domain_recall="equal_domain_recall")
    for r in rows:
        for metric,col in columns.items():
            s,lo,hi=band(ci[(r["model"],metric)],EXPECTED_BANDS[(r["model"],metric)])
            require(0<=lo<=hi<=1 and close(s,r[col]),"interval estimate differs")
    for metric,col in columns.items():
        s,lo,hi=band(diff[metric],EXPECTED_DIFF[metric])
        require(-1<=lo<=hi<=1 and close(s,rows[1][col]-rows[0][col]),"paired difference differs")
    decision=e.criterion(result["intervals"],result["paired_differences"],5000,audit["collection_structure_warning"])
    require(all(result[k]==val for k,val in decision.items()) and result["success_criterion_met"] is False,
            "prespecified decision differs")
    return rows,ci,diff

def records(folder,name):
    return pd.read_csv(Path(folder)/(name+".csv"),float_precision="round_trip").to_dict("records")

def verify_final(args):
    initial=snapshot();prior,ref,audit,old,old_freeze,env=e.verify(args)
    require(prior==EVAL_PIN,"prior evaluation source differs")
    d=Path(args.evaluation_dir);m=p11.read_json(d/"manifest.json")
    p11.check_inventory(d,m,e.OUTPUTS)
    require(set(p.name for p in d.iterdir())==e.OUTPUTS|{"manifest.json"},"evaluation folder inventory differs")
    require(m["phase"]=="12B-evaluate" and all(m[k]==val for k,val in EVAL_PIN.items())
            and m["external_audit_sha256"]==e.AUDIT_SHA
            and m["freeze_sha256"]==m["outputs_sha256"]["freeze_before_external.json"]
            and m["training_run"] is True and m["predictions_run"] is True
            and all(m[k] is False for k in ("external_tuning","raw_rows_exported","model_binaries_exported","embedded_urls_visited")),"manifest differs")
    f=p11.read_json(d/"freeze_before_external.json");r=p11.read_json(d/"primary_result.json")
    require(f["phase"]=="12B-evaluate" and f["reviewed_execution"]==EVAL_PIN and f["external_audit_sha256"]==e.AUDIT_SHA
            and f["external_membership_sha256"]==e.TEST_DIGEST and f["reference"]==ref and f["environment"]==env
            and f["fit_row_sha256"]==prev.EXPECTED["fit"][-1]==old_freeze["fit_row_digest"]
            and f["calibration_row_sha256"]==prev.EXPECTED["calibration"][-1]==old_freeze["calibration_row_digest"]
            and f["models"]==list(e.MODELS) and set(f["model_fingerprints_sha1"])==set(e.MODELS)
            and all(len(x)==40 and all(c in "0123456789abcdef" for c in x) for x in f["model_fingerprints_sha1"].values()),"freeze provenance differs")
    for n,k in (("external_metrics","external_metrics"),("bootstrap_intervals","intervals"),("paired_differences","paired_differences")):
        e.check_csv(d,n,r[k])
    cal=records(d,"calibration_metrics")
    rows,ci,diff=check_result(r,audit,f,cal)
    verified={"initial":initial,"evaluation_manifest_sha256":p11.digest(d/"manifest.json"),
              "evaluation_primary_sha256":p11.digest(d/"primary_result.json"),
              "evaluation_freeze_sha256":m["freeze_sha256"],"evaluation_output_sha256":m["outputs_sha256"],
              "external_audit_sha256":e.AUDIT_SHA,"external_audit_manifest_sha256":p11.digest(Path(args.external_audit_dir)/"manifest.json"),
              "phase12a_screen_manifest_sha256":ref["screen_manifest_sha256"],"addendum_sha256":e.prep.ADDENDUM_SHA,
              "external_cohort_membership_sha256":e.TEST_DIGEST,"prior_evaluation_pin":EVAL_PIN,
              "phase13_aggregate_only":True,"raw_source_replay":False,"independent_peer_review":False}
    return r,cal,verified

def synthesize(r,cal,verified):
    rows=r["external_metrics"];rf,hy=rows
    diff={x["metric"]:x for x in r["paired_differences"]}
    increments={"net_additional_true_positives":hy["tp"]-rf["tp"],"net_additional_false_positives":hy["fp"]-rf["fp"],
                "net_fewer_false_negatives":rf["fn"]-hy["fn"],
                "false_positive_rate_increase_pp":100*(hy["fpr"]-rf["fpr"]),
                "recall_increase_pp":100*(hy["recall"]-rf["recall"]),
                "false_alarms_per_1000_benign":{"host_rf":1000*rf["fpr"],"host_hybrid_lr":1000*hy["fpr"]}}
    return {"phase":"13","status":"aggregate_consistency_verified","external_cohort":r["external_cohort"],
            "comparison":rows,"calibration":cal,"intervals":r["intervals"],"paired_differences":list(diff.values()),
            "operating_point_tradeoff":increments,"prespecified_checks":r["checks"],
            "success_criterion_met":r["success_criterion_met"],"collection_structure_warning":r["collection_structure_warning"],
            "structure_differences":r["structure_differences"],"provenance":verified,
            "conclusions":["Hybrid LR yielded higher URL and equal-domain phishing recall and higher ROC-AUC.",
                           "Both observed false-positive rates exceeded the prespecified 5% target; hybrid also failed the upper-interval requirement.",
                           "The paired recall gain interval excluded zero, but the joint constrained-improvement criterion was not met.",
                           "Higher AUC does not establish improved operating performance at the frozen thresholds."],
            "limitations":["Conditional domain-cluster intervals reflect only this selected cohort and fitted models, not retraining variation or future populations.",
                           "Source collection structure differs by class, including a 42.91 percentage-point path-share contrast; hostname-only models may still reflect source bias.",
                           "Previously encountered domains and URL keys were excluded, but content, feed and campaign overlap may remain.",
                           "External dataset release date does not establish independent chronological validation.",
                           "Aggregate integrity checks cannot independently reconstruct raw scores, AUC, bootstrap draws, or model fitting; no raw data or model binaries were loaded.",
                           "No deployment guarantee, no external threshold tuning, and no claim of independent peer review."],
            "raw_datasets_loaded":False,"training_run":False,"predictions_run":False}

def render(s):
    r,h=s["comparison"]; d={x["metric"]:x for x in s["paired_differences"]};i=s["operating_point_tradeoff"]
    pct=lambda x:f"{100*x:.2f}%"
    ci=lambda x:f"{100*x['lower_95']:.2f}–{100*x['upper_95']:.2f} percentage points"
    rows=["# PhishGuard AI — Phase 13 Scientific Synthesis",
          "", "## Scope and outcome",
          "", "Aggregate integrity review of the frozen Phase 12B external comparison. No model was trained or scored in this phase.",
          "", "**Prespecified constrained-improvement criterion: not met.**", "",
          "External test: 17,393 URLs (13,466 benign; 3,927 phishing) across 17,076 domains. "
          "Both models were fitted on the previously audited July–September 2024 fit cohort and used thresholds frozen from October 2024 calibration only.",
          "", "## External performance at the frozen thresholds", "",
          "| Metric | Random Forest | Hybrid Logistic Regression |",
          "|---|---:|---:|"]
    for label,key in (("Recall","recall"),("False-positive rate","fpr"),("Precision","precision"),("Accuracy","accuracy"),
                      ("F1","f1"),("Balanced accuracy","balanced_accuracy"),("ROC-AUC","roc_auc"),("Average precision","average_precision"),
                      ("Equal-domain recall","equal_domain_recall")):
        rows.append(f"| {label} | {pct(r[key])} | {pct(h[key])} |")
    for label,key in (("True positives","tp"),("False positives","fp"),("False negatives","fn"),("True negatives","tn")):
        rows.append(f"| {label} | {r[key]:,} | {h[key]:,} |")
    rows.extend(["","## Paired domain-cluster bootstrap (5,000 valid draws)","",
        f"URL recall increased by {i['recall_increase_pp']:.2f} percentage points (95% interval: {ci(d['url_recall'])}). "
        f"URL FPR increased by {i['false_positive_rate_increase_pp']:.2f} percentage points (95% interval: {ci(d['url_fpr'])}). "
        f"The net cohort trade-off was {i['net_additional_true_positives']:,} additional true positives and {i['net_additional_false_positives']:,} additional false positives.",
        "", "## Prespecified success checks", ""])
    rows.extend(f"- {k.replace('_',' ')}: {'PASS' if v else 'FAIL'}" for k,v in s["prespecified_checks"].items())
    rows.extend(["","## Interpretation",""]+["- "+x for x in s["conclusions"]]+["","## Limitations",""]+["- "+x for x in s["limitations"]])
    rows.extend(["","The frozen result is retained unchanged. Any new training or threshold selection would require a separately specified study and an untouched test cohort.",""])
    return "\n".join(rows)

def finalize(out,initial):
    out=Path(out);tmp=out.with_name(out.name+".partial")
    m=p11.read_json(tmp/"manifest.json")
    require(m["phase"]=="13" and all(m[k]==v for k,v in initial.items())
            and m["training_run"] is False and m["predictions_run"] is False
            and set(p.name for p in tmp.iterdir())==OUTPUTS|{"manifest.json"},"incomplete summary")
    p11.check_inventory(tmp,m,OUTPUTS)
    for delay in (0,.5,1,2,4):
        if out.exists():raise FileExistsError
        time.sleep(delay)
        try:tmp.rename(out);return
        except PermissionError:continue
    raise PermissionError

def analyze(args,r,cal,evidence):
    out=Path(args.out);tmp=out.with_name(out.name+".partial")
    if out.exists() or tmp.exists():raise FileExistsError
    s=synthesize(r,cal,evidence); initial=evidence["initial"]
    require(snapshot()==initial,"source changed")
    tmp.mkdir(parents=True)
    p11.write_json(tmp/"scientific_summary.json",s)
    p11.write_json(tmp/"evidence_register.json",evidence)
    (tmp/"scientific_report.md").write_text(render(s),encoding="utf-8")
    pd.DataFrame(s["comparison"]).to_csv(tmp/"model_comparison.csv",index=False)
    pd.DataFrame(s["paired_differences"]).to_csv(tmp/"paired_differences.csv",index=False)
    import shutil
    d=Path(args.evaluation_dir)
    shutil.copyfile(d/"comparison.png",tmp/"comparison.png")
    p11.check_hash(tmp/"comparison.png",evidence["evaluation_output_sha256"]["comparison.png"])
    p11.check_hash(d/"manifest.json",evidence["evaluation_manifest_sha256"])
    p11.check_inventory(d,p11.read_json(d/"manifest.json"),e.OUTPUTS)
    require(snapshot()==initial,"source changed")
    p11.write_json(tmp/"manifest.json",{"phase":"13",**initial,"phase12b_manifest_sha256":evidence["evaluation_manifest_sha256"],
        "training_run":False,"predictions_run":False,"outputs_sha256":{n:p11.digest(tmp/n) for n in sorted(OUTPUTS)}})
    finalize(out,initial)
    print(render(s),flush=True)
    print("Summary SHA-256: "+p11.digest(out/"scientific_summary.json"))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("verify","analyze","finalize"))
    for name,default in (("evaluation-dir","results_phase12b_evaluate"),("external-audit-dir","results_phase12b_audit"),
        ("audit-dir","results_phase12a_v11_audit"),("screen-dir","results_phase12a_v11_screen"),("inspection-dir","results_phase12b_inspect"),
        ("xlsx-dir","results_phase12b_xlsx"),("reference","results_phase11_2"),("phase10-dir","results_phase10"),
        ("phase9-dir","results_phase9_2"),("diagnostic-dir","results_phase11_numeric"),("phase9-audit-dir","results_phase9_1_audit"),
        ("original-dir","results_phase9_audit"),("phase8-dir","results_phase8"),("out","results_phase13")):
        p.add_argument("--"+name,default=default)
    args=p.parse_args()
    try:
        r,cal,evidence=verify_final(args)
        print("Phase 12B evaluation hashes, candidate selection, confusion counts, intervals and decision verified.",flush=True)
        if args.command=="verify":print(json.dumps(evidence,indent=2));print("No raw datasets, training or predictions.")
        elif args.command=="finalize":finalize(args.out,evidence["initial"]);print("Completed summary finalized.")
        else:analyze(args,r,cal,evidence)
    except FileExistsError:
        print("STOPPED: Existing output. Preserve it.",file=sys.stderr);return 1
    except Exception as exc:
        msg=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(("Phase 13:","Phase 12","Hash changed:","Original pinned","Prior source")) else type(exc).__name__
        print("STOPPED: "+msg+" Preserve prior records.",file=sys.stderr);return 1
    return 0

if __name__=="__main__":raise SystemExit(main())
