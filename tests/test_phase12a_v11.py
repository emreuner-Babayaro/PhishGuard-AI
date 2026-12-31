"""Offline synthetic tests for protocol 1.1, including actual model helpers."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
import pandas as pd

from phishguard import phase12a_v11 as v
from phishguard import phase5 as p5, phase6 as p6, phase9 as p9


def synthetic_roles():
    roles={}
    for j,(role,date) in enumerate(zip(v.original.ROLES,("2024-07-15","2024-09-10","2024-09-20"))):
        rows=[]
        for i in range(40):
            y=i%2
            domain=f"{'alpha' if not y else 'bravo'}{j}x{i}.example"
            k=f"synthetic-{j}-{i}"
            rows.append(dict(row_id=100*j+i,date=date,domain=domain,key=k,loose_key=k,sample=k,y=y,
                             url=f"https://{domain}/{'sample' if y else ''}"))
        roles[role]=pd.DataFrame(rows)
    return roles


def policy_rows(values):
    return pd.DataFrame([dict(candidate=c,policy=v.RANK_POLICY,recall=r,fpr=f,
                domain_recall=d,domain_fpr=.04) for c,(r,f,d) in zip(v.CANDIDATES,values)])


class Tests(unittest.TestCase):
    def test_new_pin_and_unchanged_old_pin(self):
        self.assertIn("code_sha256",v.snapshot())
        self.assertEqual(v.original.snapshot(),v.OLD_SNAPSHOT)

    def test_domain_weighting_and_mixed_labels(self):
        y=np.array([1,1,1,1,0,0,0,0])
        domains=np.array(["a","a","a","b","a","a","a","b"])
        scores=np.array([.9,.9,.9,.1,.9,.9,.9,.1])
        r=v.domain_rates(y,scores,domains,.5)
        self.assertEqual(r,{"domain_fpr":.5,"domain_recall":.5})
        self.assertEqual(np.mean(scores[y==1]>=.5),.75)
        self.assertEqual(np.mean(scores[y==0]>=.5),.75)

    def test_structure_is_aggregate(self):
        roles=synthetic_roles()
        s=v.structure(roles)
        self.assertEqual(len(s),6)
        self.assertEqual(s[0]["nonroot_path_share"],0)
        self.assertEqual(s[1]["nonroot_path_share"],1)
        self.assertTrue(all(r["https_share"]==1 for r in s))
        self.assertTrue(all("url" not in r and "domain" not in r for r in s))

    def test_small_gain_is_not_qualified(self):
        rows=policy_rows([(.5,.05,.50),(.50001,.05,.51),(.51,.05,.52),(.50,.05,.54)])
        self.assertIsNone(v.choose(rows)[0]["provisional_candidate"])

    def test_operating_transfer_fpr_not_used_for_decision(self):
        rows=policy_rows([(.5,.05,.50),(.70,.05,.61),(.51,.05,.55),(.50,.05,.5)])
        # Historical review's 5.8% reference and 5.01% candidate case:
        # transfer errors are still reported, but not used to reject the ranking.
        transfer=rows.copy();transfer["policy"]="calibrated_cap"
        transfer.loc[0,"fpr"]=.058;transfer.loc[1,"fpr"]=.0501
        self.assertEqual(v.choose(pd.concat([rows,transfer]))[0]["provisional_candidate"],"normalized_full_rf")

    def test_no_equal_domain_loss_and_two_point_boundary(self):
        rows=policy_rows([(.50,.05,.50),(.70,.05,.49),(.52,.05,.50),(.519,.04,.55)])
        r,details=v.choose(rows)
        self.assertEqual(r["provisional_candidate"],"host_char_lr")
        self.assertFalse(details[1]["qualifies"])
        self.assertTrue(details[2]["qualifies"])

    def test_equal_domain_tie_then_fpr_then_order(self):
        rows=policy_rows([(.5,.05,.5),(.6,.04,.55),(.6,.05,.56),(.6,.04,.56)])
        self.assertEqual(v.choose(rows)[0]["provisional_candidate"],"host_hybrid_lr")
        rows.loc[2,"fpr"]=.04
        self.assertEqual(v.choose(rows)[0]["provisional_candidate"],"host_char_lr")

    def test_reference_cap_is_enforced(self):
        rows=policy_rows([(.5,.058,.5),(.7,.05,.6),(.55,.05,.55),(.56,.04,.6)])
        with self.assertRaises(ValueError):v.choose(rows)

    def test_load_inner_uses_only_original_fit_and_reviewed_memberships(self):
        fit=pd.concat(list(synthetic_roles().values()),ignore_index=True)
        old_ref={"release":{"synthetic":True},"cohorts":[],"versions":{}}
        freeze={"fit_row_digest":p9.row_digest(fit)}
        # A loader stand-in returns extra cohorts deliberately invalid for model fitting.
        prev=SimpleNamespace(load_reviewed=lambda *a:(
            {"fit":fit,"calibration":None,"early_test":None,"late_test":None},old_ref))
        args=SimpleNamespace(data_dir="",phase9_audit_dir="",original_dir="",phase8_dir="",old_audit_dir="")
        helpers=(prev,p9,p5)
        _,old=v.original.load_inner(args,old_ref,freeze,v.OLD_SNAPSHOT,helpers)
        # This small fixture is ineligible; verify that the amended audit preserves that state.
        with patch.object(v,"check_old_audit",return_value=old):
            roles,new=v.load_inner(args,old_ref,freeze,v.snapshot(),helpers)
        self.assertEqual(new["cohorts"],old["cohorts"])
        self.assertFalse(new["eligible"])
        self.assertFalse(new["predictions_run"])
        self.assertEqual(set(roles),set(v.original.ROLES))
        with patch.object(v,"check_old_audit",return_value={}):
            with self.assertRaises(ValueError):v.load_inner(args,old_ref,freeze,v.snapshot(),helpers)

    def test_real_models_and_real_metric_helpers_end_to_end(self):
        roles=synthetic_roles();initial=v.snapshot()
        # Bypass the real size gate for tiny synthetic fixtures only.
        report={"phase":"12A-v1.1-audit","eligible":True,"reviewed_execution":initial,
                "environment":v.environment(),"cohorts":[dict(role=k,rows=len(d)) for k,d in roles.items()],
                "structure_shares":v.structure(roles)}
        ref={"versions":{},"release":{}}
        with tempfile.TemporaryDirectory() as folder:
            audit=Path(folder)/"audit";out=Path(folder)/"screen"
            v.save_audit(report,audit)
            args=SimpleNamespace(audit_dir=audit,audit_sha256=v.p11.digest(audit/"audit.json"),out=out)
            v.screen(args,roles,report,initial,ref,p5,p6)
            m=v.p11.read_json(out/"manifest.json")
            v.p11.check_inventory(out,m,v.SCREEN_FILES)
            self.assertFalse(m["historical_tests_scored"])
            frozen=v.p11.read_json(out/"freeze_before_selection.json")
            self.assertEqual(frozen["status"],"all_candidates_and_operating_thresholds_frozen")
            self.assertFalse(frozen["ranking_thresholds_frozen"])
            s=pd.read_csv(out/"selection_metrics.csv")
            self.assertEqual(len(s),12)
            self.assertEqual(len(s[s.policy==v.RANK_POLICY]),4)
            self.assertTrue((s.loc[s.policy==v.RANK_POLICY,"fpr"]<=.05).all())
            for r in s.loc[s.policy=="calibrated_cap"].itertuples():
                self.assertAlmostEqual(r.threshold,frozen["operating_thresholds"][r.candidate]["calibrated_cap"],places=14)
            self.assertEqual(len(pd.read_csv(out/"calibration_metrics.csv")),8)
            self.assertEqual(len(pd.read_csv(out/"candidate_comparison.csv")),4)
            self.assertTrue({"domain_fpr","domain_recall"}<=set(s.columns))
            with (audit/"structure_shares.csv").open("a") as f:f.write("tamper\n")
            with self.assertRaises(ValueError):v.check_audit(audit,args.audit_sha256,report)


if __name__=="__main__":unittest.main()
