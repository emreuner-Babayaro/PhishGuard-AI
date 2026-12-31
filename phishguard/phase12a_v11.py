"""Phase 12A protocol 1.1: matched-cap, domain-aware development screening."""
import argparse
import importlib.metadata
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import phase12a as original
from . import phase11 as p11

ROOT=Path(__file__).resolve().parents[1]
PROTOCOL=ROOT/"docs"/"PROTOCOL_PHASE12A_V11.md"
PIN=ROOT/"docs"/"PHASE12A_V11_PIN.json"
OLD_AUDIT_SHA="f08da914dcf859fa65deb43c45aa0aad58f75fd7909f50d4511ad8431a99d00c"
OLD_SNAPSHOT={"code_sha256":"4568aa9a0f11338a8d3caaedc1650dae3ca0cea3f9116efd41184fb07db96df8",
              "protocol_sha256":"c622b3e02435ff0de85f2a24867ea71eebc83a1be5501c401a7b64ed5f98037e",
              "pin_sha256":"a9ede2fb7ba1b657067ba6818cfe9c5b4b0776ba89efe7b13841e7bdf185be7a"}
CAP=.05
GAIN=.02
EPS=1e-12
CANDIDATES=original.CANDIDATES
REFERENCE_SHA=original.REFERENCE_SHA
RANK_POLICY="ranking_only_selection_cap"
TARGET={"name":"Phishing and Legitimate Websites Dataset","version":"1.0",
        "doi":"10.5281/zenodo.21379702","release_date":"2026-07-15",
        "status":"designated_before_screening_conditional_on_unscored_audit",
        "temporal_independence_claim":False}
AUDIT_FILES={"audit.json","cohorts.csv","structure_shares.csv"}
SCREEN_FILES={"freeze_before_selection.json","calibration_metrics.csv","selection_metrics.csv",
              "candidate_comparison.csv","primary_result.json","comparison.png"}

def snapshot():
    if original.snapshot()!=OLD_SNAPSHOT:
        raise ValueError("Original Phase 12A protocol or code differs.")
    value={"code_sha256":p11.digest(__file__),"protocol_sha256":p11.digest(PROTOCOL),
           "pin_sha256":p11.digest(PIN)}
    if p11.read_json(PIN)!={"phase":"12A","protocol_version":"1.1",
        "code_sha256":value["code_sha256"],"protocol_sha256":value["protocol_sha256"],
        "original_snapshot":OLD_SNAPSHOT,"original_audit_sha256":OLD_AUDIT_SHA,
        "phase11_2_manifest_sha256":REFERENCE_SHA,"external_target":TARGET}:
        raise ValueError("Phase 12A v1.1 pin differs.")
    return value

def environment():
    return {"python":platform.python_version(),**{
        name:importlib.metadata.version(name) for name in (
          "numpy","pandas","scikit-learn","scipy","threadpoolctl","tldextract","pyarrow","matplotlib","requests")}}

def check_old_audit(folder):
    folder=Path(folder)
    p11.check_hash(folder/"audit.json",OLD_AUDIT_SHA)
    m=p11.read_json(folder/"manifest.json")
    p11.check_inventory(folder,m,original.AUDIT_FILES)
    a=p11.read_json(folder/"audit.json")
    if (m["phase"]!="12A-audit" or any(m[k]!=v for k,v in OLD_SNAPSHOT.items())
            or m["phase11_2_manifest_sha256"]!=REFERENCE_SHA
            or a["reviewed_execution"]!=OLD_SNAPSHOT
            or a["phase"]!="12A-audit" or not a["eligible"]
            or a["training_run"] or a["predictions_run"] or a["historical_tests_scored"]):
        raise ValueError("Original Phase 12A audit differs.")
    return a

def structure(roles):
    """Class-level indicators only; no URL, hostname, path or query exported."""
    from .features import parse
    rows=[]
    for name in original.ROLES:
        d=roles[name]
        for y,label in ((0,"benign"),(1,"phishing")):
            subset=d.loc[d.y==y]
            counts=np.zeros(4,dtype=np.int64)
            for u in subset.url:
                _,parts,host=parse(u)
                counts += (parts.scheme.lower()=="https", host.lower().startswith("www."),
                           parts.path not in ("","/"), bool(parts.query))
            n=len(subset)
            rows.append(dict(role=name,label=label,rows=n,
                https_share=float(counts[0]/n) if n else None,
                www_share=float(counts[1]/n) if n else None,
                nonroot_path_share=float(counts[2]/n) if n else None,
                query_share=float(counts[3]/n) if n else None))
    return rows

def load_inner(args,ref,freeze,initial,helpers=None):
    # Recompute the exact v1.0 split. It was audited, but never scored.
    roles,old=original.load_inner(args,ref,freeze,OLD_SNAPSHOT,helpers)
    if check_old_audit(args.old_audit_dir)!=old:
        raise ValueError("Original audited memberships or aggregate record differs.")
    if snapshot()!=initial:
        raise ValueError("Phase 12A v1.1 source changed.")
    report={"phase":"12A-v1.1-audit","protocol_version":"1.1",
            "reviewed_execution":initial,"original_audit_sha256":OLD_AUDIT_SHA,
            "phase11_2_manifest_sha256":REFERENCE_SHA,"release":ref["release"],
            "versions":ref["versions"],"environment":environment(),
            "partition":old["partition"],"cohorts":old["cohorts"],
            "structure_shares":structure(roles),"eligible":old["eligible"],
            "external_target":TARGET,"minimum_url_recall_gain":GAIN,
            "candidate_order":list(CANDIDATES),"ranking_fpr_cap":CAP,
            "original_candidate_history_known":True,
            "training_run":False,"predictions_run":False,
            "october_used_for_selection":False,"historical_tests_scored":False}
    return roles,report

def output_paths(out):
    dest=Path(out);tmp=dest.with_name(dest.name+".partial")
    if dest.exists() or tmp.exists():raise FileExistsError
    tmp.mkdir(parents=True)
    return dest,tmp

def finalize(out):
    dest=Path(out);tmp=dest.with_name(dest.name+".partial")
    m=p11.read_json(tmp/"manifest.json")
    files={"12A-v1.1-audit":AUDIT_FILES,"12A-v1.1-screen":SCREEN_FILES}.get(m.get("phase"))
    if (files is None or m.get("original_audit_sha256")!=OLD_AUDIT_SHA
            or m.get("phase11_2_manifest_sha256")!=REFERENCE_SHA
            or any(m.get(k)!=v for k,v in snapshot().items())
            or set(x.name for x in tmp.iterdir())!=files|{"manifest.json"}):
        raise ValueError("Incomplete Phase 12A v1.1 output.")
    for delay in (0,.5,1,2,4):
        if dest.exists():raise FileExistsError
        time.sleep(delay)
        p11.check_inventory(tmp,m,files)
        try:tmp.rename(dest);return
        except PermissionError:pass
    raise PermissionError

def save_audit(report,out):
    dest,tmp=output_paths(out)
    pd.DataFrame(report["cohorts"]).to_csv(tmp/"cohorts.csv",index=False)
    pd.DataFrame(report["structure_shares"]).to_csv(tmp/"structure_shares.csv",index=False)
    p11.write_json(tmp/"audit.json",report)
    p11.write_json(tmp/"manifest.json",{"phase":"12A-v1.1-audit",
        **report["reviewed_execution"],"original_audit_sha256":OLD_AUDIT_SHA,
        "phase11_2_manifest_sha256":REFERENCE_SHA,
        "outputs_sha256":{n:p11.digest(tmp/n) for n in sorted(AUDIT_FILES)}})
    finalize(dest)
    print("Audit SHA-256: "+p11.digest(dest/"audit.json"),flush=True)
    print("All partitions eligible:",report["eligible"],". Original cohort memberships unchanged. No fitting or predictions.",flush=True)

def check_audit(folder,expected_sha,report):
    folder=Path(folder)
    p11.check_hash(folder/"audit.json",expected_sha)
    m=p11.read_json(folder/"manifest.json")
    p11.check_inventory(folder,m,AUDIT_FILES)
    if (m["phase"]!="12A-v1.1-audit" or m["original_audit_sha256"]!=OLD_AUDIT_SHA
            or m["phase11_2_manifest_sha256"]!=REFERENCE_SHA
            or any(m[k]!=v for k,v in report["reviewed_execution"].items())
            or p11.read_json(folder/"audit.json")!=report or not report["eligible"]):
        raise ValueError("Reviewed v1.1 audit differs or is ineligible.")

def domain_rates(y,score,domain,threshold):
    y=np.asarray(y);score=np.asarray(score,float);domain=np.asarray(domain)
    if (y.ndim!=1 or score.shape!=y.shape or domain.shape!=y.shape
            or set(y)!={0,1} or not np.isfinite(score).all()
            or ((score<0)|(score>1)).any() or not np.isfinite(threshold)
            or pd.isna(domain).any() or (domain=="").any()):
        raise ValueError("Invalid domain-weighted metric input.")
    flag=score>=threshold
    rates={}
    for label,key in ((0,"domain_fpr"),(1,"domain_recall")):
        mask=y==label
        rates[key]=float(pd.Series(flag[mask]).groupby(domain[mask],sort=True).mean().mean())
    return rates

def measure(p6,frame,score,threshold):
    y=frame.y.to_numpy()
    row=p6.measurements(y,score,threshold)
    row.update(domain_rates(y,score,frame.domain.to_numpy(),threshold))
    return row

def choose(rows):
    primary=rows.loc[rows.policy==RANK_POLICY].set_index("candidate")
    if len(primary)!=len(CANDIDATES) or not primary.index.is_unique or set(primary.index)!=set(CANDIDATES):
        raise ValueError("Candidate primary inventory differs.")
    if any(not np.isfinite(primary[k]).all() or ((primary[k]<0)|(primary[k]>1)).any()
           for k in ("recall","fpr","domain_recall","domain_fpr")):
        raise ValueError("Invalid candidate metrics.")
    # Each candidate, including the reference, must satisfy the same empirical URL cap.
    if (primary.fpr>CAP+EPS).any():raise ValueError("Ranking cap failed.")
    base=primary.loc[CANDIDATES[0]]
    decisions=[]
    for c in CANDIDATES:
        r=primary.loc[c]
        ur=float(r.recall-base.recall);dr=float(r.domain_recall-base.domain_recall)
        qualifies=c!=CANDIDATES[0] and ur>=GAIN-EPS and dr>=-EPS
        decisions.append(dict(candidate=c,ranking_url_fpr=float(r.fpr),
            ranking_url_recall=float(r.recall),ranking_domain_fpr=float(r.domain_fpr),
            ranking_domain_recall=float(r.domain_recall),url_recall_gain=ur,
            domain_recall_gain=dr,qualifies=bool(qualifies)))
    options=[r for r in decisions if r["qualifies"]]
    # Deterministic fixed order for exact ties. No operating-threshold metric enters this rule.
    chosen=min(options,key=lambda r:(-r["ranking_url_recall"],-r["ranking_domain_recall"],
                  r["ranking_url_fpr"],CANDIDATES.index(r["candidate"])))["candidate"] if options else None
    return {"provisional_candidate":chosen,"baseline":CANDIDATES[0],
            "status":"candidate_for_future_validation" if chosen else "no_candidate_met_improvement_rule",
            "primary_policy":RANK_POLICY,"ranking_threshold_is_operating_threshold":False,
            "selection_rule":"Both models capped at URL FPR 0.05 on selection; >=0.02 absolute URL recall gain and no equal-domain recall loss; rank by max URL recall, max domain recall, min URL FPR, fixed order.",
            "minimum_url_recall_gain":GAIN,"candidate_comparison":decisions},decisions

def screen(args,roles,report,initial,ref,p5,p6,factory=original.Candidate):
    if not args.audit_sha256:raise ValueError("Reviewed v1.1 audit SHA-256 required.")
    check_audit(args.audit_dir,args.audit_sha256,report)
    if snapshot()!=initial:raise ValueError("Phase 12A v1.1 source changed.")
    dest,tmp=output_paths(args.out)
    fit,cal=roles["inner_fit"],roles["inner_calibration"]
    y,cy=fit.y.to_numpy(),cal.y.to_numpy()
    weights=p5.fit_weights(y,np.repeat("phreshphish",len(y)))
    models,ts,cal_rows={},{},[]
    freeze=tmp/"freeze_before_selection.json"
    p11.write_json(freeze,{"reviewed_execution":initial,"status":"before_fitting","selection_predictions_run":False})
    for i,c in enumerate(CANDIDATES,1):
        print(f"Candidate {i}/{len(CANDIDATES)}: {c}; fit/calibration only",flush=True)
        model=factory(c,p5).fit(fit.url,y,weights)
        score=model.score(cal.url)
        thresholds={"fixed_0_5":.5,"calibrated_cap":p6.threshold_for_cap(score[cy==0],CAP)}
        for policy,t in thresholds.items():
            row=measure(p6,cal,score,t)
            if policy=="calibrated_cap" and row["fpr"]>CAP:raise ValueError("Candidate calibration cap failed.")
            cal_rows.append(dict(candidate=c,policy=policy,threshold=t,threshold_use="calibration_or_fixed",**row))
        models[c]=model;ts[c]=thresholds
    if snapshot()!=initial:raise ValueError("Phase 12A v1.1 source changed.")
    p11.write_json(freeze,{"reviewed_execution":initial,"status":"all_candidates_and_operating_thresholds_frozen",
                           "audit_sha256":args.audit_sha256,"partition":report["cohorts"],
                           "candidate_order":list(CANDIDATES),"seed":original.SEED,
                           "operating_thresholds":ts,"ranking_thresholds_frozen":False,
                           "ranking_thresholds_policy":RANK_POLICY,"selection_predictions_run":False,
                           "external_target":TARGET})
    frsha=p11.digest(freeze)
    sel=roles["inner_selection"];sy=sel.y.to_numpy();rows=[]
    for c in CANDIDATES:
        print("Frozen inner selection scoring: "+c,flush=True)
        score=models[c].score(sel.url)
        # The frozen operating thresholds are read only. The new threshold is a
        # descriptive ranking statistic computed on selection, never an operating threshold.
        for policy,t in ts[c].items():
            rows.append(dict(candidate=c,policy=policy,threshold=t,threshold_use="frozen_transfer",**measure(p6,sel,score,t)))
        t=p6.threshold_for_cap(score[sy==0],CAP)
        row=measure(p6,sel,score,t)
        if row["fpr"]>CAP:raise ValueError("Ranking cap failed.")
        rows.append(dict(candidate=c,policy=RANK_POLICY,threshold=t,threshold_use="ranking_only_never_deploy",**row))
    del models
    cal_df,selection_df=pd.DataFrame(cal_rows),pd.DataFrame(rows)
    result,decisions=choose(selection_df)
    result.update(phase="12A-v1.1-screen",scope="exploratory contemporaneous development screening",
                  historical_tests_scored=False,october_used_for_selection=False,
                  independent_new_test=False,external_target=TARGET,
                  interpretation="Optimistic selection metrics. No independent or deployment performance; ties may make realized FPRs lower than and unequal to the cap.")
    cal_df.to_csv(tmp/"calibration_metrics.csv",index=False)
    selection_df.to_csv(tmp/"selection_metrics.csv",index=False)
    pd.DataFrame(decisions).to_csv(tmp/"candidate_comparison.csv",index=False)
    p11.write_json(tmp/"primary_result.json",result)
    plot(selection_df,tmp/"comparison.png")
    p11.check_hash(freeze,frsha)
    if snapshot()!=initial or environment()!=report["environment"]:
        raise ValueError("Phase 12A v1.1 source or environment changed.")
    p11.write_json(tmp/"manifest.json",dict(phase="12A-v1.1-screen",**initial,
        original_audit_sha256=OLD_AUDIT_SHA,phase11_2_manifest_sha256=REFERENCE_SHA,
        audit_sha256=args.audit_sha256,freeze_sha256=frsha,versions=ref["versions"],release=ref["release"],
        environment=report["environment"],cohorts=report["cohorts"],candidate_order=list(CANDIDATES),
        external_target=TARGET,seed=original.SEED,training_run=True,selection_predictions_run=True,
        ranking_thresholds_not_operating=True,historical_tests_scored=False,october_used_for_selection=False,
        test_predictions_run=False,model_binaries_retained=False,raw_scores_retained=False,embedded_urls_visited=False,
        outputs_sha256={n:p11.digest(tmp/n) for n in sorted(SCREEN_FILES)}))
    finalize(dest)
    print(json.dumps(result,indent=2),flush=True)

def plot(df,path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig,axes=plt.subplots(2,2,figsize=(12,7),sharey=True)
    for ax,key,title in zip(axes.flat,("fpr","recall","domain_fpr","domain_recall"),
            ("URL-weighted FPR","URL-weighted recall","Equal-domain FPR","Equal-domain recall")):
        labels=list(CANDIDATES);pos=np.arange(len(labels))
        for policy,shift,color,label in ((RANK_POLICY,-.18,"#2478a8","Ranking-only cap"),
                                         ("calibrated_cap",.18,"#d78537","Frozen transfer")):
            data=df[df.policy==policy].set_index("candidate").loc[labels]
            ax.barh(pos+shift,data[key],height=.32,color=color,label=label)
        ax.set(yticks=pos,yticklabels=labels,xlim=(0,1),title=title)
        ax.grid(axis="x",alpha=.2)
        if key=="fpr":ax.axvline(CAP,ls="--",color="gray")
    axes[0,0].legend(fontsize=8)
    fig.suptitle("Phase 12A v1.1 — Development selection (not independent validation)")
    fig.tight_layout();fig.savefig(path,dpi=160,bbox_inches="tight");plt.close(fig)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["verify","audit","screen","finalize"])
    parser.add_argument("--reference",default="results_phase11_2")
    parser.add_argument("--phase10-dir",default="results_phase10")
    parser.add_argument("--phase9-dir",default="results_phase9_2")
    parser.add_argument("--diagnostic-dir",default="results_phase11_numeric")
    parser.add_argument("--data-dir",default="data/phreshphish")
    parser.add_argument("--phase9-audit-dir",default="results_phase9_1_audit")
    parser.add_argument("--original-dir",default="results_phase9_audit")
    parser.add_argument("--phase8-dir",default="results_phase8")
    parser.add_argument("--old-audit-dir",default="results_phase12_audit")
    parser.add_argument("--audit-dir",default="results_phase12a_v11_audit")
    parser.add_argument("--audit-sha256")
    parser.add_argument("--out",default="results_phase12a_v11_screen")
    args=parser.parse_args()
    try:
        initial=snapshot();ref,freeze=original.reference(args)
        check_old_audit(args.old_audit_dir)
        if any(Path(p).exists() for p in ("results_phase12_screen","results_phase12_screen.partial")):
            raise ValueError("Original v1.0 screening output exists; preserve and review before proceeding.")
        print("Phase 12A v1.1 pin, original audit and Phase 9–11.2 references verified.",flush=True)
        if args.command=="verify":
            print(json.dumps({"pin":initial,"environment":environment(),"external_target":TARGET},indent=2))
            print("No data loaded, fitting or predictions.");return 0
        if args.command=="finalize":finalize(args.out);print("Finalized without fitting.");return 0
        if args.command=="screen" and not args.audit_sha256:
            raise ValueError("Reviewed v1.1 audit SHA-256 required.")
        roles,report=load_inner(args,ref,freeze,initial)
        if args.command=="audit":save_audit(report,args.audit_dir)
        else:
            from . import phase5 as p5,phase6 as p6
            screen(args,roles,report,initial,ref,p5,p6)
    except FileExistsError:
        print("STOPPED: Output exists; preserve files.",file=sys.stderr);return 1
    except PermissionError:
        print("STOPPED: PermissionError; preserve files. If manifest complete, finalize using matching --out.",file=sys.stderr);return 1
    except Exception as exc:
        allowed=("Original Phase 12A","Original audited memberships","Original v1.0 screening",
                 "Phase 12A v1.1","Reviewed v1.1 audit","Ranking cap failed","Candidate calibration",
                 "Hash changed:","Invalid candidate metrics","Invalid domain-weighted")
        msg=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(allowed) else type(exc).__name__
        print("STOPPED: "+msg+" Preserve files and report last stage.",file=sys.stderr);return 1
    return 0

if __name__=="__main__":raise SystemExit(main())
