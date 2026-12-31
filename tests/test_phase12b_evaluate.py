"""Synthetic tests for frozen paired evaluation: no real data or URLs contacted."""
import unittest
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
import numpy as np
import pandas as pd
from phishguard import phase12b_evaluate as e

class Tests(unittest.TestCase):
    def test_pin(self):
        self.assertIn("pin_sha256",e.snapshot())

    def test_mixed_label_domains_and_weighting(self):
        y=np.array([0,0,0,1,1,1])
        domains=np.array(["a","a","b","a","c","c"])
        decisions={"host_rf":np.array([True,True,False,False,True,False]),
                   "host_hybrid_lr":np.array([False,False,True,True,True,False])}
        x=e.cluster_arrays(y,domains,decisions)
        self.assertEqual(x.shape,(3,12))
        p=e.metrics_from_sums(x.sum(axis=0))
        np.testing.assert_allclose(p,[[2/3,1/3,.5,.25],[1/3,2/3,.5,.75]])

    def test_paired_bootstrap_identical(self):
        y=np.array([0,1,0,1,1])
        domains=np.array(["a","a","b","b","c"])
        flags=np.array([False,True,True,False,True])
        clusters=e.cluster_arrays(y,domains,{n:flags for n in e.MODELS})
        x=e.bootstrap(clusters,draws=100,seed=42)
        np.testing.assert_array_equal(x[:,0,:],x[:,1,:])
        np.testing.assert_array_equal(x,e.bootstrap(clusters,draws=100,seed=42))
        self.assertTrue((x>=0).all() and (x<=1).all())
        self.assertLess(len(x),100)

    def test_bootstrap_against_direct_draws(self):
        y=np.array([0,0,1,1,0,1]);d=np.array(["a","a","a","b","c","c"])
        f=np.array([0,1,0,1,1,0],bool);g=~f
        x=e.cluster_arrays(y,d,dict(zip(e.MODELS,[f,g])))
        rng=np.random.default_rng(123);direct=[]
        for sample in rng.integers(0,3,size=(32,3)):
            # Explicitly duplicate whole domain clusters, keeping class-specific rates.
            ys=[];ps=[];ds=[]
            for j,i in enumerate(sample):
                mask=d==sorted(set(d))[i]
                ys.extend(y[mask]);ps.extend(zip(f[mask],g[mask]));ds.extend([str(j)]*int(mask.sum()))
            if set(ys)!={0,1}:continue
            a=np.array(ys);pred=np.array(ps);ds=np.array(ds);r=[]
            for i in range(2):
                z=[]
                for c in (0,1):
                    z.append(pred[a==c,i].mean())
                for c in (0,1):
                    z.append(np.mean([pred[(a==c)&(ds==k),i].mean() for k in set(ds[a==c])]))
                r.append(z)
            direct.append(r)
        np.testing.assert_allclose(e.bootstrap(x,draws=32,seed=123),np.array(direct))

    def test_success_all_gates(self):
        p=np.array([[.04,.6,.04,.7],[.03,.66,.03,.75]])
        boot=np.tile(p,(5000,1,1))
        rows,diff=e.intervals(p,boot)
        self.assertTrue(e.criterion(rows,diff,5000,True)["success_criterion_met"])
        self.assertFalse(e.criterion(rows,diff,4749,True)["success_criterion_met"])
        for key in ("upper_95","estimate"):
            modified=[dict(r) for r in rows]
            next(r for r in modified if r["model"]==e.MODELS[1] and r["metric"]=="url_fpr")[key]=.051
            self.assertFalse(e.criterion(modified,diff,5000,True)["success_criterion_met"])
        modified=[dict(r) for r in diff]
        next(r for r in modified if r["metric"]=="url_recall")["lower_95"]=0
        self.assertFalse(e.criterion(rows,modified,5000,True)["success_criterion_met"])
        modified=[dict(r) for r in diff]
        next(r for r in modified if r["metric"]=="domain_recall")["estimate"]=-.01
        self.assertFalse(e.criterion(rows,modified,5000,True)["success_criterion_met"])

    def test_calibration_only_fit(self):
        fit=pd.DataFrame({"url":["fit1","fit2","fit3","fit4"],"y":[0,0,1,1]})
        cal=pd.DataFrame({"url":["cal1","cal2","cal3","cal4"],"y":[0,0,1,1]})
        calls=[]
        class Fake:
            def __init__(self,name,_):self.name=name
            def fit(self,urls,y,w):
                calls.append(("fit",tuple(urls)));self.model=self.name;return self
            def score(self,urls):
                calls.append(("score",tuple(urls)));return np.array([.1,.2,.5,.9])
        models,t,rows,hashes=e.fit_models(fit,cal,Fake)
        self.assertEqual(list(models),list(e.MODELS))
        self.assertTrue(all(x>0.2 for x in t.values()))
        self.assertTrue(all(x["fpr"]==0 for x in rows))
        self.assertEqual(calls,[("fit",tuple(fit.url)),("score",tuple(cal.url))]*2)

    def test_actual_candidates_on_synthetic_hosts(self):
        fit=pd.DataFrame({"url":[f"https://{base}{i}.example.test/" for base in ("alpha", "verify") for i in range(24)],
                          "y":[0]*24+[1]*24})
        cal=pd.DataFrame({"url":[f"https://{base}{i}.example.invalid/" for base in ("alpha", "verify") for i in range(6)],
                          "y":[0]*6+[1]*6})
        models,t,rows,hashes=e.fit_models(fit,cal)
        self.assertTrue(all(row["fpr"]<=.05 for row in rows))
        for name in e.MODELS:
            self.assertEqual(e.model_hash(models[name]),hashes[name])
            scores=models[name].score(["https://alpha.example.org/","https://verify.example.net/"])
            self.assertEqual(scores.shape,(2,))
            self.assertTrue(np.isfinite(scores).all())

    def test_invalid_flags_reject(self):
        with self.assertRaises(ValueError):
            e.cluster_arrays([0,1],["a","b"],{n:np.array([0,1]) for n in e.MODELS})

    def test_absent_class_draws_and_intervals(self):
        x=e.cluster_arrays([0,1],["a","b"],{n:np.array([False,True]) for n in e.MODELS})
        b=e.bootstrap(x,draws=100,seed=3)
        self.assertGreater(len(b),0);self.assertLess(len(b),100)
        p=e.metrics_from_sums(x.sum(axis=0))
        rows,d=e.intervals(p,b)
        self.assertEqual(len(rows),8);self.assertEqual(len(d),4)
        self.assertEqual(next(r for r in d if r["metric"]=="url_recall")["estimate"],0)

    def test_synthetic_end_to_end_outputs(self):
        from types import SimpleNamespace
        import json
        with TemporaryDirectory() as t:
            def part(prefix, n):
                raw=pd.DataFrame({"url":[f"https://{base}{i}.{prefix}.test/" for base in ("alpha","verify") for i in range(n)],
                                  "y":[0]*n+[1]*n})
                for k in e.a.KEYS:raw[k]=[f"{prefix}_{k}_{i}" for i in range(len(raw))]
                return raw
            fit,cal,target=part("fit",12),part("cal",6),part("target",8)
            args=SimpleNamespace(out=Path(t)/"result",archive="synthetic",external_audit_dir="unused")
            pin={"synthetic":"pin"};env={"synthetic":"env"};ref={"winner":e.MODELS[1]}
            audit={"cohorts":[{"rows":len(target)}],"collection_structure_warning":True,
                   "absolute_class_structure_differences":{}}
            with patch.object(e,"replay_target",return_value=target),patch.object(e,"load_development",return_value=(fit,cal)),patch.object(e,"check_audit",return_value=audit),patch.object(e,"snapshot",return_value=pin),patch.object(e.v,"environment",return_value=env),patch.object(e.p9,"row_digest",return_value="synthetic"):
                e.evaluate(args,pin,ref,audit,{}, {},env)
            self.assertEqual(set(p.name for p in args.out.iterdir()),e.OUTPUTS|{"manifest.json"})
            m=json.loads((args.out/"manifest.json").read_text())
            self.assertFalse(m["external_tuning"])
            e.p11.check_inventory(args.out,m,e.OUTPUTS)
            for f in args.out.glob("*.json"):
                self.assertNotIn("alpha0.target.test",f.read_text())

    def test_csv_replay(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"test.csv";path.write_text("a\n1\n")
            e.check_csv(tmp,"test",[{"a":1}])
            with self.assertRaises(ValueError):e.check_csv(tmp,"test",[{"a":2}])

if __name__=="__main__":unittest.main()
