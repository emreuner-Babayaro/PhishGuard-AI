"""Synthetic Phase 11.2 checks, no actual data or trained real models."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
import pandas as pd

from phishguard import phase11_serial as s


class FakeForest:
    def __init__(self):
        self.n_jobs=-1
        self.classes_=[0,1]
        self.calls=0
        self.trained=False

    def set_params(self,**params):
        for k,v in params.items(): setattr(self,k,v)
        return self

    def fit(self,X,y,sample_weight):
        assert self.n_jobs==-1
        self.trained=True
        return self

    def predict_proba(self,X):
        assert self.trained and self.n_jobs==1
        self.calls+=1
        v=np.asarray(X["feature"],float)
        return np.column_stack([1-v,v])


def measure(y,v,t):
    y=np.asarray(y);a=v>=t
    tn=int(((y==0)&~a).sum());fp=int(((y==0)&a).sum())
    fn=int(((y==1)&~a).sum());tp=int(((y==1)&a).sum())
    r=tp/(tp+fn);f=fp/(tn+fp)
    return dict(rows=len(y),phishing_rows=int(y.sum()),tn=tn,fp=fp,fn=fn,tp=tp,
                accuracy=(tn+tp)/len(y),precision=tp/max(tp+fp,1),recall=r,
                f1=2*tp/max(2*tp+fp+fn,1),fpr=f,balanced_accuracy=(r+1-f)/2,
                roc_auc=.75,average_precision=.75)


def simulation(tmp):
    root=Path(tmp)
    roles={}
    for role,date in (("fit","2024-08-01"),("calibration","2024-10-01"),("early_test","2025-06-01"),("late_test","2025-10-01")):
        roles[role]=pd.DataFrame(dict(y=[0,0,0,1,1,1],url=[.1,.4,.6,.4,.7,.8],
                                      domain=[f"{role}-{i}" for i in (1,1,2,3,4,4)],date=date))
    cohorts=[]
    for role,t in roles.items():
        cohorts.append(dict(role=role,rows=len(t),benign_rows=3,phishing_rows=3,benign_domains=2,phishing_domains=2))
    freeze=dict(fit_row_digest="fit",calibration_row_digest="calibration",features=["feature"],
                forest_parameters={"n_jobs":-1})
    ref=dict(cohorts=cohorts,release={"synthetic":True},versions={"synthetic":True})
    reference=root/"old";reference.mkdir()
    cal=[];mt=[]
    for seed in s.p11.SEEDS:
        for policy in s.p11.POLICIES:
            t=.5 if policy=="fixed_0_5" else np.nextafter(.6,np.inf)
            d=dict(seed=seed,policy=policy,representation=s.p11.REP,threshold=t,
                   **measure(roles["calibration"].y,np.asarray(roles["calibration"].url),t))
            cal.append(d)
            for period in s.p11.PERIODS: mt.append(dict(period=period,**d))
    pd.DataFrame(cal).to_csv(reference/"calibration_metrics.csv",index=False)
    pd.DataFrame(mt).to_csv(reference/"seed_metrics.csv",index=False)
    ref["outputs_sha256"]={n:s.p11.digest(reference/n) for n in ("calibration_metrics.csv","seed_metrics.csv")}
    prev=SimpleNamespace(load_reviewed=lambda *args: (roles,ref))
    p9=SimpleNamespace(KEYS=("domain",),CAP=.05,row_digest=lambda t:str(t.domain.iloc[0]).rsplit("-",1)[0])
    p5=SimpleNamespace(destination=lambda a:(Path(a),Path(a+".partial")),log=lambda *a:None,
                       representation_matrix=lambda urls,rep:pd.DataFrame({"feature":np.asarray(urls)}),
                       fit_weights=lambda y,src:np.ones(len(y)),forest=FakeForest)
    p6=SimpleNamespace(measurements=measure,threshold_for_cap=lambda a,cap:np.nextafter(max(a),np.inf))
    args=SimpleNamespace(out=str(root/"results"),data_dir="unused",audit_dir="unused",original_dir="unused",
                         phase8_dir="unused",reference=str(reference),diagnostic_dir="unused")
    return args,ref,freeze,(prev,p9,p5,p6)


class Tests(unittest.TestCase):
    def test_pin(self):
        self.assertIn("code_sha256",s.snapshot())

    def test_serial_repeat(self):
        m=FakeForest().set_params(n_jobs=1);m.trained=True
        X=pd.DataFrame({"feature":[.2,.6]})
        self.assertTrue(np.array_equal(s.serial_scores(m,X),[.2,.6]))
        self.assertEqual(m.calls,2)

    def test_serial_repeat_fails_when_changed(self):
        m=FakeForest().set_params(n_jobs=1);m.trained=True
        m.predict_proba=lambda X:np.array([[.5,.5]]) if not getattr(m,"seen",False) and not setattr(m,"seen",True) else np.array([[.4,.6]])
        with self.assertRaises(ValueError):s.serial_scores(m,[1])

    def test_parallel_rejected(self):
        m=FakeForest()
        with self.assertRaises(ValueError):s.serial_scores(m,[1])

    def test_full_synthetic_orchestration(self):
        with tempfile.TemporaryDirectory() as tmp:
            args,ref,freeze,helpers=simulation(tmp)
            with patch.object(s,"verify_diagnostic",return_value=({},{})):
                s.evaluate(args,ref,freeze,{},s.snapshot(),helpers=helpers)
            p=Path(args.out)
            self.assertEqual(set(x.name for x in p.iterdir()),s.OUTPUTS|{"manifest.json"})
            m=s.p11.read_json(p/"manifest.json")
            self.assertEqual(m["repeat_checks"],30)
            self.assertTrue(m["original_phase11_replay_remains_failed"])
            self.assertEqual(len(pd.read_csv(p/"historical_comparison.csv")),60)
            s.p11.check_inventory(p,m,s.OUTPUTS)

    def test_history_denominator_gate(self):
        a=pd.DataFrame([dict(seed=1,rows=20,phishing_rows=10,tn=8,fp=2,fn=3,tp=7,
                             threshold=.5,accuracy=.75,precision=.7,recall=.7,f1=.7,fpr=.2,
                             balanced_accuracy=.75,roc_auc=.7,average_precision=.7)])
        b=a.copy();b.loc[0,"rows"]=21
        with self.assertRaises(ValueError):s.history_deltas(a,b,["seed"])

    def test_acknowledgement_gate(self):
        with patch.object(s.p11,"verify_reference",return_value=({},{})),patch.object(s,"verify_diagnostic",return_value=({},{})),patch.object(s,"evaluate") as ev,patch.object(s.sys,"argv",["phase11_serial","evaluate"]):
            self.assertEqual(s.main(),1);ev.assert_not_called()
