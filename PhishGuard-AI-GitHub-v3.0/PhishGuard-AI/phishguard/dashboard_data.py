"""Read-only research console for the reviewed Phase 3 runs.

Never contacts the submitted URL or performs training. Only loads exact local
Phase 3A model artifacts after byte-level verification.
"""
import hashlib
import json
import re
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
import tldextract

from .features import has_scheme, parse, domain_group, is_ip
from .phase3_features import REPRESENTATIONS, feature_sets
from .phase3b import EXPECTED_MODELS

NAMES = {
    "full_original": "Full original",
    "normalized_full": "Normalized full",
    "host_original": "Host original",
    "host_lexical": "Host lexical",
}
DESCRIPTIONS = {
    "full_original": "18 original lexical URL features",
    "normalized_full": "17 scheme-neutral lexical features",
    "host_original": "8 original hostname features",
    "host_lexical": "17 expanded hostname features",
}
METRICS = {"accuracy":"Accuracy", "precision":"Precision", "recall":"Recall",
           "f1":"F1", "fpr":"False positive rate", "roc_auc":"ROC-AUC"}
THRESHOLD = 0.5
# Digests of the aggregate output files provided and reviewed by the author.
# This console represents that original completed run, not a new evaluation.
ARTIFACT_HASHES = {
    "results_phase3/internal_summary.csv": "50fb3b051c1a0b6dca716066274e6716266a271c4076d617b403bde4f0c0f4f6",
    "results_phase3/external_metrics.csv": "a59a9f785e6e73647fe67db910a67af896346b192e8e4b8af6277d8b24b11c14",
    "results_phase3/fold_metrics.csv": "4d11aee3fb2a55aed5fa32d4028bd150b9cdef8d99fac2a8d779cbe1a2e2fb0a",
    "results_phase3/leakage.csv": "ca7801b4421aa83735b6700abb3c9ce1594d02f031dcd2fe7457cec36350cdc4",
    "results_phase3/manifest.json": "3c90a1220f3ab533db787892c454aef70c63e4c47d3099c63acb89418f3236b3",
    "results_phase3b/metrics.csv": "bd50e67d5f46dc1bf748cf58b399de88f3b077574b6c2b1c5900174b7e4e0a36",
    "results_phase3b/manifest.json": "a77d2a8cea55d80e8bee871131701d14828dbf91c6ee96bd1366c659a2bccd70",
    "results_phase3b_audit/audit.json": "5c38bb2e57ffe52cff693451092c3d91bbe0d3b3ad117267558086993151f60e",
    "results_phase3b_audit/cohorts.csv": "7badcb2c190a4498776fa8e3bf452f43f614be776eaae7de4a322b38711454c5",
    "results_phase3b_audit/structure_shares.csv": "91d8875c91ab72c35c6fb9a5dd7fa0a34ad6de7d824dd8d1786a7867648bfc83",
}
SCOPE3A = {"cleaned":"All cleaned", "domain_disjoint":"Training-domain disjoint"}
SCOPE3B = {"cleaned":"All cleaned", "train_disjoint":"Training disjoint",
           "both_disjoint":"Disjoint from both prior corpora"}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class IntegrityError(ValueError):
    """An expected local research artifact was absent or changed."""


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def verify_file(path, expected):
    p = Path(path)
    if not p.is_file():
        raise IntegrityError(f"Missing local artifact: {p.name} (in {p.parent.name}).")
    if digest(p) != expected:
        raise IntegrityError(f"Artifact differs from the reviewed original: {p.parent.name}/{p.name}.")
    return p


def assert_external_metrics(frame, expected_subsets):
    """Cross-check the threshold-based metric fields against confusion counts."""
    if len(frame) != len(REPRESENTATIONS)*len(expected_subsets):
        raise IntegrityError("External result row count differs from the reviewed study.")
    if frame.duplicated(["representation","subset"]).any() or set(frame.representation)!=set(REPRESENTATIONS) or set(frame.subset)!=set(expected_subsets):
        raise IntegrityError("Incomplete or duplicate model/cohort results.")
    for _, r in frame.iterrows():
        tn,fp,fn,tp=[int(r[k]) for k in ("tn","fp","fn","tp")]
        if min(tn,fp,fn,tp)<0 or tn+fp!=r.benign_rows or fn+tp!=r.phishing_rows or tn+fp+fn+tp!=r.rows or min(tn+fp,fn+tp)==0:
            raise IntegrityError("Confusion counts do not match cohort counts.")
        calc={"accuracy":(tn+tp)/r.rows,"precision":tp/max(tp+fp,1),
              "recall":tp/(tp+fn),"f1":2*tp/max(2*tp+fp+fn,1),"fpr":fp/(fp+tn)}
        if any(not np.isclose(r[k],v,rtol=1e-10,atol=1e-12) for k,v in calc.items()) or not 0<=r.roc_auc<=1:
            raise IntegrityError("External metric inconsistency.")


def load_reports(root):
    root=Path(root)
    for name, expected in ARTIFACT_HASHES.items():
        verify_file(root/name, expected)
    a=root/"results_phase3"
    b=root/"results_phase3b"
    aud=root/"results_phase3b_audit"
    ma=json.loads((a/"manifest.json").read_text(encoding="utf-8"))
    mb=json.loads((b/"manifest.json").read_text(encoding="utf-8"))
    audit=json.loads((aud/"audit.json").read_text(encoding="utf-8"))
    if ma["model_sha256"]!=EXPECTED_MODELS or mb["frozen_models"]!=EXPECTED_MODELS:
        raise IntegrityError("Unexpected original model manifest.")
    if (ma["protocol_version"]!="3.0A" or mb["protocol"]!="3.0B"
            or ma["threshold"]!=THRESHOLD or mb["threshold"]!=THRESHOLD
            or mb["model_training_run"] or not mb["model_predictions_run"]
            or not mb["primary_eligible"] or audit["model_predictions_run"]
            or any(mb.get(k)!=v for k,v in audit.items() if k!="model_predictions_run")):
        raise IntegrityError("Audit and evaluation manifests disagree.")
    i=pd.read_csv(a/"internal_summary.csv")
    e1=pd.read_csv(a/"external_metrics.csv")
    e2=pd.read_csv(b/"metrics.csv")
    leakage=pd.read_csv(a/"leakage.csv")
    folds=pd.read_csv(a/"fold_metrics.csv")
    if len(folds)!=20 or folds.duplicated(["representation","fold"]).any() or not leakage[["shared_domains","shared_keys"]].eq(0).all().all():
        raise IntegrityError("Phase 3A fold integrity check failed.")
    assert_external_metrics(e1,SCOPE3A)
    assert_external_metrics(e2,SCOPE3B)
    return {"internal":i,"phishstorm":e1,"urlphish":e2,
            "cohorts":pd.read_csv(aud/"cohorts.csv"),
            "structure":pd.read_csv(aud/"structure_shares.csv"),"folds":folds,
            "leakage":leakage,"a_manifest":ma,"b_manifest":mb,"audit":audit}


def valid_url(value):
    raw=str(value).strip()
    if not raw or len(raw)>4096 or CONTROL.search(str(value)) or any(c.isspace() for c in raw):
        raise ValueError("Enter a nonempty URL without whitespace or control characters (max. 4,096 characters).")
    if "\\" in raw:
        raise ValueError("Backslashes make URL interpretation ambiguous.")
    if has_scheme(raw) and not raw.lower().startswith(("http://","https://")):
        raise ValueError("Use an HTTP/HTTPS URL or a hostname with optional path.")
    _, parsed, host=parse(raw)
    if not host or (not is_ip(host) and ("." not in host or any(c in host for c in ",%"))):
        raise ValueError("No plausible web hostname found.")
    # Reject clearly invalid ports before interpreting lexical features.
    try:
        _=parsed.port
    except ValueError:
        raise ValueError("Invalid port.")
    return raw,host,domain_group(raw)


def load_verified_models(root, manifest):
    versions={"sklearn":sklearn.__version__,"pandas":pd.__version__,
              "numpy":np.__version__,"tldextract":tldextract.__version__}
    if any(manifest.get(k)!=v for k,v in versions.items()):
        raise IntegrityError("Runtime library versions differ from the original Phase 3A environment.")
    if manifest.get("model_sha256")!=EXPECTED_MODELS or manifest.get("threshold")!=THRESHOLD:
        raise IntegrityError("Frozen model manifest does not match the reviewed run.")
    # Verify the representation implementation against the original code.
    for name in ("features.py","phase3_features.py"):
        verify_file(Path(__file__).with_name(name),manifest["code_sha256"][name])
    models_dir=Path(root)/"results_phase3"/"models"
    models={}
    for rep in REPRESENTATIONS:
        path=verify_file(models_dir/f"{rep}.joblib",EXPECTED_MODELS[rep])
        # These are local, author-generated artifacts; no uploaded model execution.
        bundle=joblib.load(path)
        if (bundle.get("representation")!=rep or bundle.get("threshold")!=THRESHOLD
                or list(bundle.get("columns",[]))!=manifest["feature_columns"][rep]
                or list(bundle["model"].classes_)!=[0,1]):
            raise IntegrityError(f"Invalid frozen model bundle: {rep}.")
        models[rep]=bundle
    return models


def analyze_url(url, bundles):
    raw,host,group=valid_url(url)
    features=feature_sets([raw])
    rows=[]
    for rep in REPRESENTATIONS:
        b=bundles[rep]
        if list(features[rep])!=list(b["columns"]):
            raise IntegrityError(f"Unexpected feature columns: {rep}.")
        score=float(b["model"].predict_proba(features[rep])[0,1])
        if not np.isfinite(score) or not 0<=score<=1:
            raise IntegrityError(f"Invalid model score: {rep}.")
        rows.append({"representation":rep,"model":NAMES[rep],"score":score,
                     "flagged":score>=THRESHOLD})
    return {"hostname":host,"domain_group":group,"rows":rows,
            "features":{rep:features[rep].iloc[0].to_dict() for rep in REPRESENTATIONS}}


def comparison_frame(reports, dataset, subset=None):
    if dataset=="internal":
        frame=reports["internal"][["representation"]+[k+"_mean" for k in METRICS]].rename(columns={k+"_mean":k for k in METRICS})
    else:
        frame=reports[dataset].loc[reports[dataset].subset==subset].copy()
    frame=frame.set_index("representation").reindex(REPRESENTATIONS).reset_index()
    frame.insert(1,"Model",frame.representation.map(NAMES))
    return frame
