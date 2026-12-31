"""Aggregate Phase 13 validation tests. No raw data, fitting or prediction."""
import copy
import unittest
from phishguard import phase13 as p

def metrics(name,threshold,counts):
    tn,fp,fn,tp=counts;benign=tn+fp;phish=fn+tp;n=benign+phish
    rec=tp/phish;fpr=fp/benign
    return {"model":name,"threshold":threshold,"rows":n,"phishing_rows":phish,
            "tn":tn,"fp":fp,"fn":fn,"tp":tp,"accuracy":(tn+tp)/n,
            "precision":tp/max(tp+fp,1),"recall":rec,"f1":2*tp/max(2*tp+fp+fn,1),
            "fpr":fpr,"balanced_accuracy":(rec+1-fpr)/2,"roc_auc":.8,"average_precision":.7}

def fixture():
    # External aggregate counts and intervals transcribed from reported result.
    # Calibration counts here are synthetic, used only to exercise checks.
    t=p.EXPECTED_THRESHOLDS.copy()
    rows=[metrics(n,t[n],p.EXPECTED_COUNTS[n]) for n in p.e.MODELS]
    cal=[metrics(n,t[n],(4531,238,8000,7772)) for n in p.e.MODELS]
    for row in rows:
        n=row["model"];row["equal_domain_recall"]=p.EXPECTED_BANDS[(n,"domain_recall")][0];row["equal_domain_fpr"]=row["fpr"]
    bands=[dict(model=n,metric=k,estimate=v[0],lower_95=v[1],upper_95=v[2]) for (n,k),v in p.EXPECTED_BANDS.items()]
    diffs=[dict(metric=k,estimate=v[0],lower_95=v[1],upper_95=v[2]) for k,v in p.EXPECTED_DIFF.items()]
    cohort={"rows":17393,"domains":17076};structure={"nonroot_path_share":.42908072319837026}
    audit={"cohorts":[cohort],"absolute_class_structure_differences":structure,"collection_structure_warning":True}
    freeze={"thresholds":t,"threshold_source":"October 2024 benign calibration only",
            "seed":42,"ranking_threshold_used":False,"external_predictions_run":False}
    r={"phase":"12B-evaluate","candidate":p.e.MODELS[1],"baseline":p.e.MODELS[0],"external_cohort":cohort,
       "structure_differences":structure,"thresholds":t.copy(),"bootstrap_draws":5000,"valid_draws":5000,"discarded_draws":0,
       "bootstrap_seed":p.e.BOOT_SEED,"intervals":bands,"paired_differences":diffs,"external_metrics":rows,
       "external_tuning":False,"independent_temporal_validation_claim":False,**p.e.criterion(bands,diffs,5000,True)}
    return r,audit,freeze,cal

class Phase13Tests(unittest.TestCase):
    def test_pin(self):self.assertIn("pin_sha256",p.snapshot())
    def test_result(self):
        r,a,f,c=fixture();rows,ci,diff=p.check_result(r,a,f,c)
        self.assertEqual(len(rows),2);self.assertEqual(len(ci),8);self.assertEqual(len(diff),4)
    def test_bad_counts(self):
        r,a,f,c=fixture();r["external_metrics"][0]["tp"]+=1
        with self.assertRaises(ValueError):p.check_result(r,a,f,c)
    def test_bad_metric(self):
        r,a,f,c=fixture();r["external_metrics"][0]["precision"]+=.1
        with self.assertRaises(ValueError):p.check_result(r,a,f,c)
    def test_bad_interval(self):
        r,a,f,c=fixture();r["intervals"][0]["lower_95"]-=.01
        with self.assertRaises(ValueError):p.check_result(r,a,f,c)
    def test_bad_decision(self):
        r,a,f,c=fixture();r["success_criterion_met"]=True
        with self.assertRaises(ValueError):p.check_result(r,a,f,c)
    def test_bad_threshold(self):
        r,a,f,c=fixture();f["thresholds"]["host_rf"]+=.001
        with self.assertRaises(ValueError):p.check_result(r,a,f,c)
    def test_bad_calibration(self):
        r,a,f,c=fixture();c[0]=metrics("host_rf",p.EXPECTED_THRESHOLDS["host_rf"],(4500,269,8000,7772))
        with self.assertRaises(ValueError):p.check_result(r,a,f,c)
    def test_synthesis(self):
        r,a,f,c=fixture();s=p.synthesize(r,c,{"synthetic":True})
        self.assertEqual(s["operating_point_tradeoff"]["net_additional_true_positives"],701)
        self.assertEqual(s["operating_point_tradeoff"]["net_additional_false_positives"],2312)
        self.assertFalse(s["success_criterion_met"]);self.assertFalse(s["training_run"])
        self.assertIn("not met",p.render(s))
        self.assertIn("2,312",p.render(s))

if __name__=="__main__":unittest.main()
