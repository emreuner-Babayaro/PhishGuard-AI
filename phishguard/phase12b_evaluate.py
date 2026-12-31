"""Phase 12B: prespecified, offline paired external validation; aggregate outputs only."""
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import joblib

from . import phase12b_audit as a, phase12b_prep as prep, phase12a as original
from . import phase12a_v11 as v, phase9_evaluate as prev, phase9 as p9
from . import phase5 as p5, phase6 as p6, phase11 as p11

ROOT=Path(__file__).resolve().parents[1]
PROTOCOL=ROOT/"docs/PROTOCOL_PHASE12B_EVALUATE.md"
PIN=ROOT/"docs/PHASE12B_EVAL_PIN.json"
AUDIT_SHA="b7323dfac3e58686b9d2e39f8298af0fa79032677708fc302692e9566424d851"
AUDIT_PIN={"code_sha256":"d247f7603502b7c939b46d987b89e85b9a9663be189f094753e4a86c4a103e9d",
           "protocol_sha256":"db175e83230447a1b95c5edf045b1770b2bdb4f7b308571d43fd0c96e605e736",
           "pin_sha256":"36f926661fc20236ae49035f27741464fe51e4ac3ed293da136eb9843d5bebc0"}
TEST_DIGEST="227f0b8e4dd89e221c450d1dedb34851e1c1385eeec8ce3803a6e331fd92d5ea"
MODELS=("host_rf","host_hybrid_lr")
CAP=.05
DRAWS=5000
BOOT_SEED=20261230
MIN_GAIN=.02
METRICS=("url_fpr","url_recall","domain_fpr","domain_recall")
OUTPUTS={"freeze_before_external.json","calibration_metrics.csv","external_metrics.csv",
         "bootstrap_intervals.csv","paired_differences.csv","primary_result.json","comparison.png"}

def snapshot():
    s={"code_sha256":p11.digest(__file__),"protocol_sha256":p11.digest(PROTOCOL),"pin_sha256":p11.digest(PIN)}
    pin=p11.read_json(PIN)
    expected={"phase":"12B-evaluate","code_sha256":s["code_sha256"],"protocol_sha256":s["protocol_sha256"],
              "external_audit_sha256":AUDIT_SHA,"external_audit_pin":AUDIT_PIN,"addendum_sha256":prep.ADDENDUM_SHA,
              "test_membership_sha256":TEST_DIGEST,"models":list(MODELS),"helper_sha256":pin["helper_sha256"]}
    if pin!=expected or a.snapshot()!=AUDIT_PIN:
        raise ValueError("Phase 12B evaluation pin differs.")
    if set(pin["helper_sha256"])!={"phase12a.py","phase12a_v11.py","phase9_evaluate.py","phase9_revision.py","phase6.py","phase3_features.py","phase12b_audit.py"}:
        raise ValueError("Phase 12B helper inventory differs.")
    for name,h in pin["helper_sha256"].items():p11.check_hash(ROOT/"phishguard"/name,h)
    return s

def check_audit(folder,ref):
    d=Path(folder);p11.check_hash(d/"audit.json",AUDIT_SHA)
    m=p11.read_json(d/"manifest.json");p11.check_inventory(d,m,a.OUTPUTS)
    report=p11.read_json(d/"audit.json")
    if (m["phase"]!="12B-audit" or any(m[k]!=v for k,v in AUDIT_PIN.items())
        or report["reviewed_execution"]!=AUDIT_PIN or report["reference"]!=ref
        or m["workbook_inspection_sha256"]!=a.XLSX_SHA or report["workbook_sha256"]!=a.WORKBOOK_SHA
        or report["source"]!=prep.SOURCE or report["archive"]["archive_sha256"]!=a.xlsx.ARCHIVE_SHA
        or report["eligible"] is not True or m["eligible"] is not True
        or any(report[k] is not False for k in ("training_run","predictions_run","embedded_urls_visited","raw_rows_exported"))
        or m["training_run"] or m["predictions_run"] or report["collection_structure_warning"] is not True):
        raise ValueError("Phase 12B audited record differs.")
    row=report["cohorts"][-1]
    checks={"subset":"primary_test","rows":17393,"domains":17076,"benign_rows":13466,"benign_domains":13466,
            "phishing_rows":3927,"phishing_domains":3612,"ordered_worksheet_row_sha256":TEST_DIGEST,"eligible":True}
    if any(row[k]!=x for k,x in checks.items()):raise ValueError("Phase 12B frozen target differs.")
    return report

def verify(args):
    initial=snapshot();snap,ref=a.verify(args)
    if snap!=AUDIT_PIN or ref["winner"]!=MODELS[1] or ref["baseline"]!=MODELS[0]:
        raise ValueError("Phase 12B selection differs.")
    audit=check_audit(args.external_audit_dir,ref)
    old_ref,freeze=original.reference(args)
    screen=p11.read_json(Path(args.screen_dir)/"manifest.json")
    env=v.environment()
    if env!=screen["environment"] or old_ref["release"]!=screen["release"]:
        raise ValueError("Phase 12B original environment or release differs.")
    return initial,ref,audit,old_ref,freeze,env

def check_csv(folder,name,rows):
    recorded=(Path(folder)/(name+".csv")).read_text(encoding="utf-8")
    rebuilt=pd.DataFrame(rows).to_csv(index=False,lineterminator="\n")
    if recorded!=rebuilt:raise ValueError("Phase 12B audit replay CSV differs: "+name)

def replay_target(args,report):
    raw,archive=a.load_target(args.archive)
    target,stages=a.clean_target(raw)
    keep,overlap,coverage=a.exclude(target,a.reference_streams(args))
    for name,path in (("phiusiil",args.phiusiil),("phishstorm",args.phishstorm),("urlphish",args.urlphish),
                      ("wangchuk",args.wangchuk),("phreshphish",Path(args.data_dir)/"metadata.csv")):
        p11.check_hash(path,next(x["sha256"] for x in coverage if x["reference"]==name))
    p11.check_hash(Path(args.data_dir)/"download_manifest.json",a.DOWNLOAD_SHA)
    stages.append(("primary_test",keep))
    attrition=[];last=None
    for name,d in stages:
        now=a.class_counts(d)
        attrition.append({"stage":name,"rows":len(d),"benign_rows":now[0],"phishing_rows":now[1],
                          "removed_benign":0 if last is None else last[0]-now[0],
                          "removed_phishing":0 if last is None else last[1]-now[1]})
        last=now
    cohorts=[a.cohort(target,"deduplicated"),a.cohort(keep,"primary_test")]
    shares=a.structure(target,"deduplicated")+a.structure(keep,"primary_test")
    x,y=shares[-2:]
    diffs={k:abs(x[k]-y[k]) if x[k] is not None and y[k] is not None else None
           for k in ("https_share","www_share","nonroot_path_share","query_share")}
    for key,val in (("archive",archive),("cohorts",cohorts),("attrition",attrition),
                    ("reference_coverage",coverage),("absolute_class_structure_differences",diffs)):
        if report[key]!=val:raise ValueError("Phase 12B audit replay differs: "+key)
    for name,rows in (("cohorts",cohorts),("attrition",attrition),("overlap",overlap),
                      ("structure_shares",shares),("reference_coverage",coverage)):
        check_csv(args.external_audit_dir,name,rows)
    if (not cohorts[-1]["eligible"] or cohorts[-1]["ordered_worksheet_row_sha256"]!=TEST_DIGEST
        or (diffs["nonroot_path_share"]>.2 or diffs["query_share"]>.2)!=report["collection_structure_warning"]):
        raise ValueError("Phase 12B replay membership or structure guard differs.")
    return keep

def load_development(args,old,old_freeze):
    roles,report=prev.load_reviewed(args.data_dir,args.phase9_audit_dir,args.original_dir,args.phase8_dir,time.perf_counter())
    if any(report[k]!=old[k] for k in ("release","cohorts","versions")):
        raise ValueError("Phase 12B historical audit differs.")
    fit,cal=roles["fit"],roles["calibration"];del roles
    for name,d in (("fit",fit),("calibration",cal)):
        expected=prev.EXPECTED[name]
        actual=(len(d),int((d.y==0).sum()),int((d.y==1).sum()),int(d.domain.nunique()),p9.row_digest(d))
        if actual!=expected or actual[-1]!=old_freeze[name+"_row_digest"]:
            raise ValueError("Phase 12B development membership differs.")
    if any(set(fit[k])&set(cal[k]) for k in p9.KEYS):
        raise ValueError("Phase 12B development overlap.")
    return fit,cal

def model_hash(model):
    # In-memory fingerprint, not a persisted model or vocabulary.
    return joblib.hash(tuple(getattr(model,x,None) for x in ("model","vectorizer","scaler")),hash_name="sha1")

def fit_models(fit,cal,factory=original.Candidate):
    """No external dataset, scores, labels or September ranking threshold enter here."""
    y=fit.y.to_numpy();cy=cal.y.to_numpy()
    weights=p5.fit_weights(y,np.repeat("phreshphish",len(y)))
    models={};thresholds={};results=[];fingerprints={}
    for name in MODELS:
        print("Development-only fitting and October calibration: "+name,flush=True)
        model=factory(name,p5).fit(fit.url,y,weights)
        score=model.score(cal.url)
        t=p6.threshold_for_cap(score[cy==0],CAP)
        row=p6.measurements(cy,score,t)
        if row["fpr"]>CAP:raise ValueError("Phase 12B calibration cap failed.")
        results.append({"model":name,"threshold":t,**row})
        models[name]=model;thresholds[name]=t;fingerprints[name]=model_hash(model)
    return models,thresholds,results,fingerprints

def cluster_arrays(y,domains,decisions):
    """One row per distinct domain, retaining its class counts and both models' flags."""
    y=np.asarray(y);domains=np.asarray(domains)
    if y.ndim!=1 or len(y)!=len(domains) or set(y)!={0,1} or pd.isna(domains).any() or (domains=="").any():
        raise ValueError("Phase 12B invalid domain/class input.")
    unique,index=np.unique(domains,return_inverse=True);n=len(unique)
    counts=np.column_stack([np.bincount(index,weights=y==c,minlength=n) for c in (0,1)])
    nums=[]
    for name in MODELS:
        pred=np.asarray(decisions[name])
        if pred.shape!=y.shape or pred.dtype!=bool:raise ValueError("Phase 12B invalid flags.")
        nums.append(np.column_stack([np.bincount(index,weights=(y==c)&pred,minlength=n) for c in (0,1)]))
    nums=np.stack(nums,axis=1) # domains, models, class (benign, phishing)
    presence=counts>0
    rates=np.divide(nums,counts[:,None,:],out=np.zeros_like(nums),where=presence[:,None,:])
    # columns: denominators per class, domain denominators, both models' URL errors/detections,
    # and class-specific domain means.
    return np.column_stack([counts,presence.astype(float),nums.reshape(n,4),rates.reshape(n,4)])

def metrics_from_sums(sums):
    # Accept one aggregate or a batch of resampled aggregate vectors.
    s=np.asarray(sums,dtype=float)
    n=s[...,0:2];d=s[...,2:4]
    with np.errstate(divide="ignore",invalid="ignore"):
        url=s[...,4:8].reshape(s.shape[:-1]+(2,2))/n[...,None,:]
        dom=s[...,8:12].reshape(s.shape[:-1]+(2,2))/d[...,None,:]
    return np.concatenate((url,dom),axis=-1)

def bootstrap(clusters,draws=DRAWS,seed=BOOT_SEED,batch=16):
    clusters=np.asarray(clusters,float);n=len(clusters)
    if n==0 or draws<=0:raise ValueError("Phase 12B invalid bootstrap input.")
    rng=np.random.default_rng(seed);blocks=[]
    for start in range(0,draws,batch):
        size=min(batch,draws-start)
        idx=rng.integers(0,n,size=(size,n))
        sums=np.column_stack([clusters[idx,j].sum(axis=1) for j in range(clusters.shape[1])])
        valid=(sums[:,:2]>0).all(axis=1)
        blocks.append(metrics_from_sums(sums[valid]))
    return np.concatenate(blocks,axis=0)

def intervals(point,boot):
    def endpoints(values):
        if not len(values):return None,None
        lo,hi=np.quantile(values,[.025,.975]);return float(lo),float(hi)
    rows=[];diff=[]
    for i,name in enumerate(MODELS):
        for j,metric in enumerate(METRICS):
            lo,hi=endpoints(boot[:,i,j])
            rows.append({"model":name,"metric":metric,"estimate":float(point[i,j]),"lower_95":lo,"upper_95":hi})
    for j,metric in enumerate(METRICS):
        lo,hi=endpoints(boot[:,1,j]-boot[:,0,j])
        diff.append({"metric":metric,"estimate":float(point[1,j]-point[0,j]),"lower_95":lo,"upper_95":hi})
    return rows,diff

def criterion(rows,diff,valid,warning):
    tol=1e-12
    c={r["metric"]:r for r in rows if r["model"]==MODELS[1]}
    b={r["metric"]:r for r in rows if r["model"]==MODELS[0]}
    delta={r["metric"]:r for r in diff}
    enough=valid>=.95*DRAWS
    checks={"adequate_bootstrap":bool(enough),
          "both_observed_fpr_at_most_0_05":bool(c["url_fpr"]["estimate"]<=CAP+tol and b["url_fpr"]["estimate"]<=CAP+tol),
          "candidate_fpr_upper_95_at_most_0_05":bool(c["url_fpr"]["upper_95"] is not None and c["url_fpr"]["upper_95"]<=CAP),
          "url_recall_gain_at_least_0_02":bool(delta["url_recall"]["estimate"]>=MIN_GAIN-tol),
          "url_recall_gain_lower_95_above_zero":bool(delta["url_recall"]["lower_95"] is not None and delta["url_recall"]["lower_95"]>0),
          "no_observed_equal_domain_recall_loss":bool(delta["domain_recall"]["estimate"]>=-tol)}
    # Host-only winner and baseline: path/query guard is recorded rather than used to disqualify.
    return {"checks":checks,"success_criterion_met":all(checks.values()),
            "collection_structure_warning":bool(warning),"structure_guard_disqualifies":False,
            "interpretation":"Conditional external comparison at frozen October calibration thresholds; not a deployment guarantee."}

def plot(rows,diff,path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig,axes=plt.subplots(1,2,figsize=(10,4.2),sharey=True)
    colors=["#64748b","#0f766e"]
    for ax,key,title in zip(axes,("url_fpr","url_recall"),("False-positive rate","Phishing recall")):
        for i,name in enumerate(MODELS):
            r=next(r for r in rows if r["model"]==name and r["metric"]==key)
            x=r["estimate"]
            if r["lower_95"] is not None:
                ax.hlines(i,r["lower_95"],r["upper_95"],color=colors[i],lw=2.5)
            ax.scatter(x,i,color=colors[i],s=50,zorder=3)
        if key=="url_fpr":ax.axvline(CAP,ls="--",color="#b45309",label="5% target");ax.legend(loc="lower right")
        ax.set(xlim=(0,1),yticks=[0,1],yticklabels=["Host RF","Hybrid LR"],title=title,xlabel="Rate")
        ax.grid(axis="x",alpha=.2)
    fig.suptitle("Phase 12B — frozen external comparison (95% domain-cluster intervals)")
    fig.tight_layout();fig.savefig(path,dpi=160,bbox_inches="tight");plt.close(fig)

def evaluate(args,initial,ref,audit,old,old_freeze,env):
    out=Path(args.out);tmp=out.with_name(out.name+".partial")
    if out.exists() or tmp.exists():raise FileExistsError
    if not args.archive:raise ValueError("Phase 12B archive required.")
    print("1/5 Replaying the entire external audit; no predictions.",flush=True)
    target=replay_target(args,audit)
    print("2/5 Reconstructing July–September fit and October calibration.",flush=True)
    fit,cal=load_development(args,old,old_freeze)
    for k in a.KEYS:
        if set(target[k])&(set(fit[k])|set(cal[k])):raise ValueError("Phase 12B residual target/development overlap.")
    if snapshot()!=initial or v.environment()!=env:raise ValueError("Phase 12B execution identity changed.")
    check_audit(args.external_audit_dir,ref)
    tmp.mkdir(parents=True)
    print("3/5 Fitting and freezing the two prespecified models.",flush=True)
    models,thresholds,calrows,fingerprints=fit_models(fit,cal)
    freeze={"phase":"12B-evaluate","reviewed_execution":initial,"external_audit_sha256":AUDIT_SHA,
            "external_membership_sha256":TEST_DIGEST,"reference":ref,"environment":env,
            "fit_row_sha256":p9.row_digest(fit),"calibration_row_sha256":p9.row_digest(cal),
            "models":list(MODELS),"model_fingerprints_sha1":fingerprints,"seed":original.SEED,
            "thresholds":thresholds,"threshold_source":"October 2024 benign calibration only",
            "ranking_threshold_used":False,"external_predictions_run":False}
    p11.write_json(tmp/"freeze_before_external.json",freeze)
    freeze_sha=p11.digest(tmp/"freeze_before_external.json")
    pd.DataFrame(calrows).to_csv(tmp/"calibration_metrics.csv",index=False)
    del fit,cal
    if snapshot()!=initial or v.environment()!=env:raise ValueError("Phase 12B execution identity changed.")
    check_audit(args.external_audit_dir,ref)
    p11.check_hash(tmp/"freeze_before_external.json",freeze_sha)
    if any(model_hash(models[n])!=fingerprints[n] for n in MODELS):raise ValueError("Phase 12B frozen model identity changed.")
    print("4/5 Frozen external scoring; no threshold adjustment.",flush=True)
    y=target.y.to_numpy();decisions={};rows=[]
    for name in MODELS:
        score=models[name].score(target.url)
        decisions[name]=score>=thresholds[name]
        rows.append({"model":name,"threshold":thresholds[name],**p6.measurements(y,score,thresholds[name])})
        del score
    clusters=cluster_arrays(y,target.domain.to_numpy(),decisions)
    point=metrics_from_sums(clusters.sum(axis=0))
    for i,row in enumerate(rows):
        if not np.allclose(point[i,:2],[row["fpr"],row["recall"]],rtol=0,atol=1e-15):
            raise ValueError("Phase 12B aggregate consistency failed.")
        row.update({"equal_domain_fpr":float(point[i,2]),"equal_domain_recall":float(point[i,3])})
    print("5/5 Paired domain-cluster bootstrap: 5,000 draws.",flush=True)
    boot=bootstrap(clusters);ci,diff=intervals(point,boot)
    result={"phase":"12B-evaluate","candidate":MODELS[1],"baseline":MODELS[0],
            "external_cohort":audit["cohorts"][-1],"thresholds":thresholds,
            "bootstrap_draws":DRAWS,"valid_draws":len(boot),"discarded_draws":DRAWS-len(boot),
            "bootstrap_seed":BOOT_SEED,"intervals":ci,"paired_differences":diff,
            "external_metrics":rows,**criterion(ci,diff,len(boot),audit["collection_structure_warning"]),
            "structure_differences":audit["absolute_class_structure_differences"],
            "external_tuning":False,"independent_temporal_validation_claim":False}
    for name,records in (("external_metrics",rows),("bootstrap_intervals",ci),("paired_differences",diff)):
        pd.DataFrame(records).to_csv(tmp/(name+".csv"),index=False)
    p11.write_json(tmp/"primary_result.json",result);plot(ci,diff,tmp/"comparison.png")
    if snapshot()!=initial:raise ValueError("Phase 12B source changed.")
    p11.check_hash(tmp/"freeze_before_external.json",freeze_sha)
    check_audit(args.external_audit_dir,ref)
    p11.write_json(tmp/"manifest.json",{"phase":"12B-evaluate",**initial,"external_audit_sha256":AUDIT_SHA,
          "freeze_sha256":freeze_sha,"training_run":True,"predictions_run":True,"external_tuning":False,
          "raw_rows_exported":False,"model_binaries_exported":False,"embedded_urls_visited":False,
          "outputs_sha256":{n:p11.digest(tmp/n) for n in sorted(OUTPUTS)}})
    finalize(out,initial)
    print(json.dumps(result,indent=2),flush=True)

def finalize(out,initial):
    out=Path(out);tmp=out.with_name(out.name+".partial")
    m=p11.read_json(tmp/"manifest.json")
    if (m["phase"]!="12B-evaluate" or m["external_audit_sha256"]!=AUDIT_SHA
        or any(m[k]!=v for k,v in initial.items()) or m["training_run"] is not True or m["predictions_run"] is not True
        or any(m[k] is not False for k in ("external_tuning","raw_rows_exported","model_binaries_exported","embedded_urls_visited"))
        or m["freeze_sha256"]!=m["outputs_sha256"]["freeze_before_external.json"]
        or set(p.name for p in tmp.iterdir())!=OUTPUTS|{"manifest.json"}):
        raise ValueError("Phase 12B incomplete evaluation.")
    p11.check_inventory(tmp,m,OUTPUTS)
    for delay in (0,.5,1,2,4):
        if out.exists():raise FileExistsError
        time.sleep(delay)
        try:tmp.rename(out);return
        except PermissionError:continue
    raise PermissionError

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("verify","evaluate","finalize"))
    p.add_argument("--archive");p.add_argument("--out",default="results_phase12b_evaluate")
    p.add_argument("--external-audit-dir",default="results_phase12b_audit")
    p.add_argument("--audit-dir",default="results_phase12a_v11_audit")
    p.add_argument("--screen-dir",default="results_phase12a_v11_screen")
    p.add_argument("--inspection-dir",default="results_phase12b_inspect")
    p.add_argument("--xlsx-dir",default="results_phase12b_xlsx")
    p.add_argument("--reference",default="results_phase11_2")
    p.add_argument("--phase10-dir",default="results_phase10")
    p.add_argument("--phase9-dir",default="results_phase9_2")
    p.add_argument("--diagnostic-dir",default="results_phase11_numeric")
    p.add_argument("--phase9-audit-dir",default="results_phase9_1_audit")
    p.add_argument("--original-dir",default="results_phase9_audit")
    p.add_argument("--phase8-dir",default="results_phase8")
    p.add_argument("--phiusiil",default="data/PhiUSIIL_Phishing_URL_Dataset.csv")
    p.add_argument("--phishstorm",default="data/phishstorm/urlset.csv.zip")
    p.add_argument("--urlphish",default="data/urlphish/URL-Phish.csv")
    p.add_argument("--wangchuk",default="data/wangchuk/Phishing URL dataset/dataset2.csv")
    p.add_argument("--data-dir",default="data/phreshphish")
    args=p.parse_args()
    try:
        checked=verify(args);initial=checked[0]
        print("Phase 12B audit, addendum, candidate selection and original development references verified.",flush=True)
        if args.command=="verify":print(json.dumps({"pin":initial,"external_audit_sha256":AUDIT_SHA,"models":MODELS,"target_rows":17393},indent=2));print("No datasets loaded, model fitting or predictions.")
        elif args.command=="finalize":finalize(args.out,initial);print("Completed evaluation finalized.")
        else:evaluate(args,*checked)
    except FileExistsError:
        print("STOPPED: Existing output; preserve it.",file=sys.stderr);return 1
    except Exception as exc:
        msg=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(("Phase 12","Hash changed:","Workbook ","Historical ","Original pinned","Prior source")) else type(exc).__name__
        print("STOPPED: "+msg+" Preserve all records and report the stage.",file=sys.stderr);return 1
    return 0

if __name__=="__main__":raise SystemExit(main())
