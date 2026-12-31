"""Phase 12A: development-only audit and fixed candidate screening."""
import argparse
import hashlib
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from . import phase11 as p11, phase11_serial as s11

ROOT=Path(__file__).resolve().parents[1]
PROTOCOL=ROOT/"docs"/"PROTOCOL_PHASE12A.md"
PIN=ROOT/"docs"/"PHASE12A_PIN.json"
REFERENCE_SHA="1080dd6440d6ee189c26f179a9b90215b09af594baa68b9ee6b13bcaf7ba0e65"
CANDIDATES=("host_rf","normalized_full_rf","host_char_lr","host_hybrid_lr")
SEED=42
CAP=.05
MINIMUM=100
KEYS=("domain","key","loose_key","sample")
ROLES=("inner_fit","inner_calibration","inner_selection")
AUDIT_FILES={"audit.json","cohorts.csv"}
RESULT_FILES={"freeze_before_selection.json","calibration_metrics.csv","selection_metrics.csv","primary_result.json","comparison.png"}


def snapshot():
    value={"code_sha256":p11.digest(__file__),"protocol_sha256":p11.digest(PROTOCOL),"pin_sha256":p11.digest(PIN)}
    if p11.read_json(PIN)!={"phase":"12A","code_sha256":value["code_sha256"],
                            "protocol_sha256":value["protocol_sha256"],"phase11_2_manifest_sha256":REFERENCE_SHA}:
        raise ValueError("Phase 12A pin differs.")
    return value


def reference(args):
    ref,freeze=p11.verify_reference(args.phase10_dir,args.phase9_dir)
    s11.verify_diagnostic(args.diagnostic_dir,ref)
    folder=Path(args.reference)
    p11.check_hash(folder/"manifest.json",REFERENCE_SHA)
    m=p11.read_json(folder/"manifest.json")
    p11.check_inventory(folder,m,s11.OUTPUTS)
    if (m["phase"]!="11.2" or m["phase10_manifest_sha256"]!=p11.PHASE10_SHA
            or m["diagnostic_manifest_sha256"]!=s11.DIAGNOSTIC_SHA
            or any(m[k]!=v for k,v in s11.snapshot().items())
            or any(m[k]!=ref[k] for k in ("release","cohorts","versions"))
            or m["test_tuning"] or not m["original_phase11_replay_remains_failed"]
            or m["repeat_checks"]!=30):
        raise ValueError("Phase 11.2 reference differs.")
    return ref,freeze


def domain_bucket(domain):
    # A fixed, label-independent partition by complete registrable-domain string.
    return hashlib.sha256(("phase12a-inner-sep-v1:"+domain).encode("utf-8")).digest()[0] < 128


def remove_overlap(frame,reference):
    flags=np.zeros(len(frame),dtype=bool)
    for key in KEYS: flags |= frame[key].isin(reference[key]).to_numpy()
    return frame.loc[~flags].copy(),int(flags.sum())


def partition(fit):
    """Only the prior audited July-Sep fit frame enters here."""
    if (not len(fit) or fit.date.min()<"2024-07-01" or fit.date.max()>="2024-10-01"
            or fit.domain.isna().any() or (fit.domain=="").any()
            or fit.row_id.duplicated().any()):
        raise ValueError("Invalid original fit window.")
    train=fit.loc[fit.date<"2024-09-01"].copy()
    sep=fit.loc[fit.date>="2024-09-01"].copy()
    sep_clean,dropped=remove_overlap(sep,train)
    buckets=sep_clean.domain.map(domain_bucket).astype(bool)
    cal0=sep_clean.loc[buckets].copy()
    sel0=sep_clean.loc[~buckets].copy()
    sel,extra=remove_overlap(sel0,cal0)
    roles={"inner_fit":train,"inner_calibration":cal0,"inner_selection":sel}
    for i,a in enumerate(ROLES):
        for b in ROLES[i+1:]:
            if any(set(roles[a][k])&set(roles[b][k]) for k in KEYS):
                raise ValueError("Inner partition overlap.")
    if len(train)+len(cal0)+len(sel)+dropped+extra!=len(fit):
        raise ValueError("Inner row conservation failed.")
    return roles,{"original_fit_rows":len(fit),"september_rows":len(sep),
                  "september_overlap_removed":dropped,"selection_residual_overlap_removed":extra}


def load_inner(args,ref,freeze,initial,helpers=None):
    if helpers is None:
        from . import phase9_evaluate as prev,phase9 as p9,phase5 as p5
    else: prev,p9,p5=helpers
    previous,audit=prev.load_reviewed(args.data_dir,args.phase9_audit_dir,args.original_dir,args.phase8_dir,time.perf_counter())
    if any(audit[k]!=ref[k] for k in ("release","cohorts","versions")):
        raise ValueError("Historical audit differs.")
    # October and historical test frames are reconstructed by the existing gate,
    # then discarded. Neither is passed to the partition/model code.
    fit=previous["fit"]
    del previous
    if p9.row_digest(fit)!=freeze["fit_row_digest"]:
        raise ValueError("Original fit digest differs.")
    roles,excluded=partition(fit)
    records=[]
    for name in ROLES:
        frame=roles[name]
        coverage=p5.coverage(frame,MINIMUM)
        if name!="inner_fit" and coverage["benign_rows"]<500:
            coverage["eligible"]=False
        records.append(dict(role=name,start=str(frame.date.min()) if len(frame) else None,
                            end=str(frame.date.max()) if len(frame) else None,
                            ordered_row_index_sha256=p9.row_digest(frame),**coverage))
    report={"phase":"12A-audit","reviewed_execution":initial,"phase11_2_manifest_sha256":REFERENCE_SHA,
            "release":ref["release"],"versions":ref["versions"],"partition":excluded,"cohorts":records,
            "eligible":all(r["eligible"] for r in records),"training_run":False,"predictions_run":False,
            "october_used_for_selection":False,"historical_tests_scored":False,
            "candidates":list(CANDIDATES),"minimum_rows_and_domains_per_class":MINIMUM,
            "minimum_benign_rows_calibration_and_selection":500}
    return roles,report


def save_audit(report,out):
    dest=Path(out);tmp=dest.with_name(dest.name+".partial")
    if dest.exists() or tmp.exists():raise FileExistsError
    tmp.mkdir(parents=True)
    pd.DataFrame(report["cohorts"]).to_csv(tmp/"cohorts.csv",index=False)
    p11.write_json(tmp/"audit.json",report)
    p11.write_json(tmp/"manifest.json",{"phase":"12A-audit",**report["reviewed_execution"],
                                      "phase11_2_manifest_sha256":REFERENCE_SHA,
                                      "outputs_sha256":{n:p11.digest(tmp/n) for n in sorted(AUDIT_FILES)}})
    finalize(dest)
    print("Audit SHA-256: "+p11.digest(dest/"audit.json"),flush=True)
    print("All partitions eligible:",report["eligible"],". No fitting or prediction.",flush=True)


def check_audit(folder,expected_sha,report):
    folder=Path(folder)
    p11.check_hash(folder/"audit.json",expected_sha)
    m=p11.read_json(folder/"manifest.json")
    p11.check_inventory(folder,m,AUDIT_FILES)
    if (m["phase"]!="12A-audit" or m["phase11_2_manifest_sha256"]!=REFERENCE_SHA
            or any(m[k]!=v for k,v in report["reviewed_execution"].items())
            or p11.read_json(folder/"audit.json")!=report or not report["eligible"]):
        raise ValueError("Reviewed inner audit differs or is ineligible.")


class Candidate:
    """Local-only features; fitted objects and vocabularies are never exported."""
    def __init__(self,name,p5):
        self.name=name;self.p5=p5
        if name not in CANDIDATES:raise ValueError("Unknown candidate.")

    def _numeric(self,urls):
        rep="normalized_full" if self.name=="normalized_full_rf" else "host_lexical"
        return self.p5.representation_matrix(urls,rep)

    def _hosts(self,urls):
        from .features import parse
        from .phase3_features import normalized_host
        return [normalized_host(parse(u)[2]) for u in urls]

    def fit(self,urls,y,weights):
        if self.name.endswith("_rf"):
            self.model=self.p5.forest().set_params(random_state=SEED)
            self.model.fit(self._numeric(urls),y,sample_weight=weights)
            self.model.set_params(n_jobs=1)
        else:
            import warnings
            from scipy.sparse import hstack,csr_matrix
            from sklearn.feature_extraction.text import TfidfVectorizer
            from sklearn.preprocessing import StandardScaler
            from sklearn.linear_model import LogisticRegression
            from sklearn.exceptions import ConvergenceWarning
            from threadpoolctl import threadpool_limits
            self.vectorizer=TfidfVectorizer(analyzer="char",ngram_range=(3,5),
                                           lowercase=False,min_df=3,max_features=50000,
                                           sublinear_tf=True,dtype=np.float64)
            X=self.vectorizer.fit_transform(self._hosts(urls))
            if self.name=="host_hybrid_lr":
                self.scaler=StandardScaler()
                dense=self.scaler.fit_transform(self._numeric(urls))
                X=hstack([X,csr_matrix(dense)],format="csr")
            self.model=LogisticRegression(solver="liblinear",C=1.0,max_iter=1000,random_state=SEED)
            with warnings.catch_warnings(),threadpool_limits(limits=1):
                warnings.simplefilter("error",ConvergenceWarning)
                self.model.fit(X,y,sample_weight=weights)
        if list(self.model.classes_)!=[0,1]:raise ValueError("Unexpected classifier classes.")
        return self

    def score(self,urls):
        from threadpoolctl import threadpool_limits
        if self.name.endswith("_rf"): X=self._numeric(urls)
        else:
            from scipy.sparse import hstack,csr_matrix
            X=self.vectorizer.transform(self._hosts(urls))
            if self.name=="host_hybrid_lr":
                X=hstack([X,csr_matrix(self.scaler.transform(self._numeric(urls)))],format="csr")
        with threadpool_limits(limits=1):
            a=np.asarray(self.model.predict_proba(X)[:,1],float).copy()
            b=np.asarray(self.model.predict_proba(X)[:,1],float).copy()
        if a.shape!=(len(urls),) or not np.isfinite(a).all() or ((a<0)|(a>1)).any() or not np.array_equal(a,b):
            raise ValueError("Candidate same-object prediction repeat failed.")
        return a


def choose(rows):
    primary=rows[rows.policy=="calibrated_cap"].set_index("candidate")
    if len(primary)!=len(CANDIDATES) or not primary.index.is_unique or set(primary.index)!=set(CANDIDATES):
        raise ValueError("Candidate primary inventory differs.")
    baseline=primary.loc["host_rf"]
    options=[c for c in CANDIDATES[1:] if primary.loc[c,"fpr"]<=CAP and primary.loc[c,"recall"]>baseline["recall"]]
    chosen=min(options,key=lambda c:(-primary.loc[c,"recall"],primary.loc[c,"fpr"],CANDIDATES.index(c))) if options else None
    return {"provisional_candidate":chosen,"baseline":"host_rf",
            "status":"candidate_for_future_validation" if chosen else "no_candidate_met_improvement_rule",
            "selection_rule":"calibrated selection FPR <= 0.05 and recall strictly above baseline; max recall then min FPR then fixed candidate order"}


def screen(args,roles,report,initial,ref,p5,p6,factory=Candidate):
    if not args.audit_sha256:raise ValueError("Reviewed audit SHA-256 required.")
    check_audit(args.audit_dir,args.audit_sha256,report)
    out=Path(args.out);tmp=out.with_name(out.name+".partial")
    if out.exists() or tmp.exists():raise FileExistsError
    if snapshot()!=initial:raise ValueError("Phase 12A source changed.")
    tmp.mkdir(parents=True)
    fit,cal=roles["inner_fit"],roles["inner_calibration"]
    y,cy=fit.y.to_numpy(),cal.y.to_numpy()
    weights=p5.fit_weights(y,np.repeat("phreshphish",len(y)))
    models,ts,cal_rows={},{},[]
    p11.write_json(tmp/"freeze_before_selection.json",{"reviewed_execution":initial,"status":"before_fitting","selection_predictions_run":False})
    for i,c in enumerate(CANDIDATES,1):
        print(f"Candidate {i}/{len(CANDIDATES)}: {c}; inner model fitting/calibration only",flush=True)
        model=factory(c,p5).fit(fit.url,y,weights)
        score=model.score(cal.url)
        thresholds={"fixed_0_5":.5,"calibrated_cap":p6.threshold_for_cap(score[cy==0],CAP)}
        for policy,t in thresholds.items():
            row=p6.measurements(cy,score,t)
            if policy=="calibrated_cap" and row["fpr"]>CAP:
                raise ValueError("Candidate calibration cap failed.")
            cal_rows.append(dict(candidate=c,policy=policy,threshold=t,**row))
        models[c]=model;ts[c]=thresholds
    if snapshot()!=initial:raise ValueError("Phase 12A source changed.")
    freeze=tmp/"freeze_before_selection.json"
    p11.write_json(freeze,{"reviewed_execution":initial,"status":"all_candidates_and_thresholds_frozen",
                           "audit_sha256":args.audit_sha256,"partition":report["cohorts"],
                           "candidate_order":list(CANDIDATES),"seed":SEED,"thresholds":ts,
                           "selection_predictions_run":False})
    frsha=p11.digest(freeze)
    selection=roles["inner_selection"]
    sy=selection.y.to_numpy()
    rows=[]
    for c in CANDIDATES:
        print("Frozen inner selection scoring: "+c,flush=True)
        score=models[c].score(selection.url)
        for policy,t in ts[c].items():
            rows.append(dict(candidate=c,policy=policy,threshold=t,**p6.measurements(sy,score,t)))
    del models
    cal_df,selection_df=pd.DataFrame(cal_rows),pd.DataFrame(rows)
    result=choose(selection_df)
    result.update(phase="12A-screen",scope="development-only candidate screening",test_predictions_run=False,
                  historical_tests_scored=False,october_used_for_selection=False,
                  independent_new_test=False,primary_policy="calibrated_cap",
                  interpretation="Selection metrics are optimistic for any chosen candidate; no external or deployment claim.")
    for df,n in ((cal_df,"calibration_metrics.csv"),(selection_df,"selection_metrics.csv")):df.to_csv(tmp/n,index=False)
    p11.write_json(tmp/"primary_result.json",result)
    plot(selection_df,tmp/"comparison.png")
    p11.check_hash(freeze,frsha)
    if snapshot()!=initial:raise ValueError("Phase 12A source changed.")
    p11.write_json(tmp/"manifest.json",dict(phase="12A-screen",**initial,phase11_2_manifest_sha256=REFERENCE_SHA,
                      audit_sha256=args.audit_sha256,freeze_sha256=frsha,versions=ref["versions"],release=ref["release"],
                      cohorts=report["cohorts"],candidate_order=list(CANDIDATES),seed=SEED,python=platform.python_version(),
                      training_run=True,selection_predictions_run=True,historical_tests_scored=False,
                      october_used_for_selection=False,test_predictions_run=False,model_binaries_retained=False,
                      raw_scores_retained=False,embedded_urls_visited=False,
                      outputs_sha256={n:p11.digest(tmp/n) for n in sorted(RESULT_FILES)}))
    finalize(out)
    print(json.dumps(result,indent=2),flush=True)


def plot(df,path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    data=df[df.policy=="calibrated_cap"].set_index("candidate").loc[list(CANDIDATES)]
    fig,axes=plt.subplots(1,2,figsize=(10,4),sharey=True)
    for ax,key,title in zip(axes,("fpr","recall"),("False-positive rate","Phishing recall")):
        ax.barh(list(CANDIDATES),data[key],color="#2E7198")
        ax.set(xlim=(0,1),title=title,xlabel="Inner selection rate")
        ax.grid(axis="x",alpha=.2)
    axes[0].axvline(CAP,ls="--",color="gray",label="5% reference");axes[0].legend()
    fig.suptitle("Phase 12A — Development-only candidate screening")
    fig.tight_layout();fig.savefig(path,dpi=160,bbox_inches="tight");plt.close(fig)


def finalize(dest):
    dest=Path(dest);tmp=dest.with_name(dest.name+".partial")
    m=p11.read_json(tmp/"manifest.json")
    files=AUDIT_FILES if m.get("phase")=="12A-audit" else RESULT_FILES if m.get("phase")=="12A-screen" else None
    if (files is None or m.get("phase11_2_manifest_sha256")!=REFERENCE_SHA
            or any(m.get(k)!=v for k,v in snapshot().items())
            or set(x.name for x in tmp.iterdir())!=files|{"manifest.json"}):
        raise ValueError("Incomplete Phase 12A output.")
    for delay in (0,.5,1,2,4):
        if dest.exists():raise FileExistsError
        time.sleep(delay);p11.check_inventory(tmp,m,files)
        try:tmp.rename(dest);return
        except PermissionError:pass
    raise PermissionError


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
    parser.add_argument("--audit-dir",default="results_phase12_audit")
    parser.add_argument("--audit-sha256")
    parser.add_argument("--out",default="results_phase12_screen")
    args=parser.parse_args()
    try:
        initial=snapshot();ref,freeze=reference(args)
        print("Phase 12A pin and Phase 9–11.2 aggregate references verified.",flush=True)
        if args.command=="verify":
            print(json.dumps(initial,indent=2));print("No data loaded, fitting or predictions.");return 0
        if args.command=="finalize":finalize(args.out);print("Finalized without fitting.");return 0
        if args.command=="screen" and not args.audit_sha256:
            print("STOPPED: reviewed audit SHA-256 required.",file=sys.stderr);return 1
        roles,report=load_inner(args,ref,freeze,initial)
        if args.command=="audit":save_audit(report,args.audit_dir)
        else:
            from . import phase5 as p5,phase6 as p6
            screen(args,roles,report,initial,ref,p5,p6)
    except FileExistsError:
        print("STOPPED: Output exists; preserve files.",file=sys.stderr);return 1
    except PermissionError:
        print("STOPPED: PermissionError; preserve files. If manifest complete, use finalize with matching --out.",file=sys.stderr);return 1
    except Exception as exc:
        allowed=("Phase 12A source changed.","Phase 12A pin differs.","Historical audit differs.",
                 "Inner partition overlap.","Reviewed inner audit differs","Candidate same-object","Candidate calibration",
                 "Reviewed audit SHA","Hash changed:","Invalid original fit","Original fit digest")
        msg=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(allowed) else type(exc).__name__
        print("STOPPED: "+msg+" Preserve files and report last stage.",file=sys.stderr);return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
