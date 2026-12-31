"""Aggregate-only release verification. No data loading, fitting or inference.

The expected manifest digests fix the exact final experiment artifacts shared
by the investigator. This cannot establish when a file existed, replay raw
scores or prove scientific independence.
"""
from pathlib import Path
import csv
import hashlib
import json
import math

ROOT = Path(__file__).resolve().parent
EXPECTED = {
    "results_phase12b_audit": "485cdf47db3f6d66de00df94b6f37855da55748cb0d8e40b87e155b349055d49",
    "results_phase12b_evaluate": "4fb9ea6f5348b825042cc73751985d9e95ed1e8b7d24653a09bd5e1dd3d7e5ef",
    "results_phase13": "75e1f632b0e69e8ceae47bb588654eb2a1ea8bebafcdc81502509d6ac3fdde86",
}

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def read(path):
    return json.loads(path.read_text(encoding="utf-8"))

def verify(root=ROOT):
    count=0
    for name, expected in EXPECTED.items():
        folder=root/name
        manifest=folder/"manifest.json"
        require(digest(manifest)==expected, f"Manifest mismatch: {name}")
        m=read(manifest)
        for n,h in m["outputs_sha256"].items():
            require(Path(n).name==n, "Invalid output filename")
            require(digest(folder/n)==h, f"Output mismatch: {name}/{n}")
            count+=1
    a=read(root/"results_phase12b_audit/audit.json")
    r=read(root/"results_phase12b_evaluate/primary_result.json")
    s=read(root/"results_phase13/scientific_summary.json")
    require(r["external_cohort"]==a["cohorts"][-1]==s["external_cohort"],"Cohort mismatch")
    require(r["external_metrics"]==s["comparison"],"Metric mismatch")
    require(r["success_criterion_met"] is False and s["success_criterion_met"] is False,"Decision mismatch")
    for x in r["external_metrics"]:
        tp,tn,fp,fn=[x[k] for k in ("tp","tn","fp","fn")]
        require(tp+fn==3927 and tn+fp==13466,"Count mismatch")
        expected={"recall":tp/(tp+fn),"fpr":fp/(fp+tn),"precision":tp/(tp+fp),
                  "accuracy":(tp+tn)/(tp+tn+fp+fn),"f1":2*tp/(2*tp+fp+fn),
                  "balanced_accuracy":(tp/(tp+fn)+tn/(tn+fp))/2}
        require(all(math.isclose(x[k],v,rel_tol=0,abs_tol=1e-12) for k,v in expected.items()),"Confusion metric mismatch")
    require(r["external_tuning"] is False and r["independent_temporal_validation_claim"] is False,"Scope mismatch")
    require(r["valid_draws"]==5000 and r["discarded_draws"]==0,"Draw count mismatch")
    print(f"{count}/19 published final output hashes and 3/3 manifest hashes verified.")
    print("Confusion-derived metrics, cohort and frozen decision agree.")
    print("Success criterion NOT met. No raw replay, retraining or prediction performed.")
    return count

if __name__=="__main__":
    verify()
