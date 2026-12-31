import math
import unittest

import numpy as np

from phishguard import phase11_numeric as d

class TestNumericDiagnostic(unittest.TestCase):
    def test_ulp_and_decision_change(self):
        t=.5
        a=np.array([math.nextafter(t,-math.inf),.7,.1])
        b=np.array([t,.7,.1])
        r=d.compare_scores(a,b,t)
        self.assertEqual(r["different_score_rows"],1)
        self.assertEqual(r["different_decision_rows"],1)
        self.assertGreater(r["max_absolute_score_difference"],0)

    def test_exact_match(self):
        r=d.compare_scores([.1,.5],[.1,.5],.5)
        self.assertEqual(r["different_score_rows"],0)
        self.assertEqual(r["different_decision_rows"],0)

    def test_bad_scores(self):
        for a,b in (([.1],[.1,.2]),([float("nan")],[.1]),([.1],[2])):
            with self.assertRaises(ValueError):
                d.compare_scores(a,b,.5)

    def test_reference_delta(self):
        row={k:3 for k in d.p11.COUNTS}
        row.update(roc_auc=.8,average_precision=.81)
        ref=dict(row); ref["tn"]=2;ref["average_precision"]=.8
        r=d.reference_delta(row,ref)
        self.assertEqual(r["tn_delta"],1)
        self.assertFalse(r["exact_counts_match"])
        self.assertFalse(r["average_precision_within_original_tolerance"])
        self.assertTrue(r["roc_auc_within_original_tolerance"])

    def test_same_model_modes_and_restore(self):
        class Fake:
            n_jobs=-1
            calls=[]
            def set_params(self,**kw): self.n_jobs=kw["n_jobs"];return self
            def predict_proba(self,X):
                self.calls.append(self.n_jobs)
                return np.repeat([[.3,.7]],len(X),axis=0)
        model=Fake()
        x=d.collect_modes(model,[0,1])
        self.assertEqual(list(x),list(d.MODES))
        self.assertEqual(model.calls,[-1,-1,1,1])
        self.assertEqual(model.n_jobs,-1)

    def test_pin(self):
        self.assertIn("code_sha256",d.snapshot())
