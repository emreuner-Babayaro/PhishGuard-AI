"""Synthetic, offline checks for the development-only Phase 12A protocol."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

from phishguard import phase12a as p


def domain(side,i):
    k=0
    while True:
        d=f"synthetic-{side}-{i}-{k}.example"
        if p.domain_bucket(d)==side:return d
        k+=1


def frame():
    rows=[]
    dates=("2024-07-15","2024-09-15","2024-09-15")
    for j,date in enumerate(dates):
        for i in range(6):
            d=domain(j!=2,100*j+i)
            rows.append(dict(row_id=100*j+i,date=date,domain=d,key=f"key-{j}-{i}",
                             loose_key=f"loose-{j}-{i}",sample=f"sample-{j}-{i}",y=i%2,
                             url=f"https://{d}/sample"))
    return pd.DataFrame(rows)


def metrics(y,v,t):
    y=np.asarray(y);a=v>=t
    fp=int(((y==0)&a).sum());tn=int(((y==0)&~a).sum())
    tp=int(((y==1)&a).sum());fn=int(((y==1)&~a).sum())
    return dict(rows=len(y),phishing_rows=int(y.sum()),fp=fp,tn=tn,tp=tp,fn=fn,
                fpr=fp/(fp+tn),recall=tp/(tp+fn))


def candidates(values):
    return pd.DataFrame([dict(candidate=c,policy="calibrated_cap",recall=r,fpr=f)
                         for c,(r,f) in zip(p.CANDIDATES,values)])


class Tests(unittest.TestCase):
    def test_pin(self):
        self.assertIn("code_sha256",p.snapshot())

    def test_inner_partition_label_blind(self):
        x=frame()
        roles,details=p.partition(x)
        self.assertEqual([len(roles[k]) for k in p.ROLES],[6,6,6])
        self.assertEqual(details["september_overlap_removed"],0)
        x.y=1-x.y
        roles2,_=p.partition(x)
        self.assertEqual([list(roles[k].row_id) for k in p.ROLES],
                         [list(roles2[k].row_id) for k in p.ROLES])

    def test_all_four_keys_drop_overlap(self):
        for key in p.KEYS:
            with self.subTest(key=key):
                x=frame()
                x.loc[6,key]=x.loc[0,key]
                roles,details=p.partition(x)
                self.assertEqual(details["september_overlap_removed"],1)
                self.assertEqual(sum(map(len,roles.values())),17)

    def test_residual_cross_bucket_key(self):
        x=frame();x.loc[12,"sample"]=x.loc[6,"sample"]
        roles,details=p.partition(x)
        self.assertEqual(details["selection_residual_overlap_removed"],1)
        self.assertEqual(len(roles["inner_selection"]),5)

    def test_original_window_violation(self):
        x=frame();x.loc[0,"date"]="2024-10-01"
        with self.assertRaises(ValueError):p.partition(x)

    def test_selection_rule(self):
        rows=candidates([(.40,.10),(.60,.06),(.55,.05),(.55,.04)])
        self.assertEqual(p.choose(rows)["provisional_candidate"],"host_hybrid_lr")
        rows.loc[3,"fpr"]=.05
        self.assertEqual(p.choose(rows)["provisional_candidate"],"host_char_lr")
        rows=candidates([(.55,.10),(.9,.06),(.55,.05),(.35,.00)])
        self.assertIsNone(p.choose(rows)["provisional_candidate"])
        with self.assertRaises(ValueError):p.choose(rows.iloc[:-1])

    def test_screen_orchestration_and_tamper_gate(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root);roles,_=p.partition(frame())
            initial=p.snapshot()
            report={"phase":"12A-audit","eligible":True,"reviewed_execution":initial,
                    "cohorts":[dict(role=k,rows=len(roles[k])) for k in p.ROLES]}
            audit=root/"audit";out=root/"out"
            p.save_audit(report,audit)
            sha=p.p11.digest(audit/"audit.json")
            args=SimpleNamespace(audit_dir=audit,audit_sha256=sha,out=out)
            calls=[]
            class Fake:
                def __init__(self,name,p5):self.name=name
                def fit(self,urls,y,weights):
                    self.assert_group(urls,"inner_fit");calls.append(("fit",self.name));return self
                def assert_group(self,urls,group):
                    assert list(urls)==list(roles[group].url)
                def score(self,urls):
                    if list(urls)==list(roles["inner_calibration"].url):
                        calls.append(("cal",self.name));return np.array([.1,.7,.2,.8,.3,.9])
                    self.assert_group(urls,"inner_selection")
                    assert sum(c[0]=="cal" for c in calls)==4
                    frozen=p.p11.read_json(out.with_name(out.name+".partial")/"freeze_before_selection.json")
                    assert frozen["status"]=="all_candidates_and_thresholds_frozen"
                    assert len(frozen["thresholds"])==4
                    calls.append(("selection",self.name))
                    return np.array([.1,.7,.2,.8,.3,.9])
            p5=SimpleNamespace(fit_weights=lambda y,s: np.ones(len(y)))
            p6=SimpleNamespace(measurements=metrics,threshold_for_cap=lambda v,c:float(np.nextafter(max(v),np.inf)))
            ref={"versions":{},"release":{}}
            p.screen(args,roles,report,initial,ref,p5,p6,factory=Fake)
            self.assertEqual(len(calls),12)
            m=p.p11.read_json(out/"manifest.json")
            p.p11.check_inventory(out,m,p.RESULT_FILES)
            self.assertEqual(len(pd.read_csv(out/"selection_metrics.csv")),8)
            self.assertFalse(m["historical_tests_scored"])
            self.assertIsNone(p.p11.read_json(out/"primary_result.json")["provisional_candidate"])
            with (audit/"cohorts.csv").open("a") as f:f.write("tamper\n")
            with self.assertRaises(ValueError):p.check_audit(audit,sha,report)

    def test_actual_candidate_algorithms_synthetic(self):
        from sklearn.ensemble import RandomForestClassifier
        urls=pd.Series([f"https://{'alpha' if i%2==0 else 'bravo'}{i}.example/" for i in range(20)])
        y=np.arange(20)%2
        def numeric(urls,rep):
            return pd.DataFrame({"x":[float("bravo" in u) for u in urls],
                                 "length":[len(u) for u in urls]})
        p5=SimpleNamespace(representation_matrix=numeric,
                           forest=lambda:RandomForestClassifier(n_estimators=100,min_samples_leaf=2,n_jobs=-1))
        with patch.object(p.Candidate,"_hosts",lambda self,us:[urlsplit(u).hostname for u in us]):
            for name in p.CANDIDATES:
                with self.subTest(candidate=name):
                    m=p.Candidate(name,p5).fit(urls,y,np.ones(len(y)))
                    scores=m.score(urls)
                    self.assertEqual(scores.shape,(len(y),))
                    self.assertTrue(np.isfinite(scores).all())
                    self.assertGreater(np.mean(scores[y==1]),np.mean(scores[y==0]))


if __name__=="__main__":unittest.main()
