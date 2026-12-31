"""Phase 11 synthetic unit checks; no dataset or network."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from types import SimpleNamespace

import numpy as np
import pandas as pd

from phishguard import phase11 as p


def example():
    # Domain 'a' includes both classes; class 0 has unequal group sizes.
    y = np.array([0, 0, 0, 0, 1, 1, 1])
    domains = np.array(["a", "a", "a", "b", "a", "c", "c"])
    f = np.zeros((len(y), 10), dtype=bool)
    f[0] = True   # persistent false positive
    f[1, :5] = True
    f[3] = True
    f[4, :] = False  # persistent false negative
    f[5, :] = True
    f[6, :4] = True  # 6/10 false negatives
    return y, domains, f


class TestPhase11(unittest.TestCase):
    def test_domain_denominators_and_weighting(self):
        a, b, c = p.class_diagnostics(*example(), "early_test", "calibrated_cap")
        self.assertEqual([x["class_domains"] for x in a], [2, 2])
        self.assertEqual([x["rows"] for x in a], [4, 3])
        self.assertAlmostEqual(a[0]["mean_url_error_rate"], 2.5/4)
        self.assertAlmostEqual(a[0]["mean_equal_domain_error_rate"], (1.5/3+1)/2)
        self.assertAlmostEqual(a[1]["mean_url_error_rate"], 1.6/3)
        self.assertAlmostEqual(a[1]["mean_equal_domain_error_rate"], (1+.6/2)/2)
        self.assertEqual(len(b), 20)
        self.assertEqual(len(c), 2)

    def test_persistence_classes_and_counts(self):
        a, _, c = p.class_diagnostics(*example(), "early_test", "calibrated_cap")
        self.assertEqual(a[0]["persistent_error_rows"], 2)
        self.assertEqual(a[1]["persistent_error_rows"], 1)
        self.assertAlmostEqual(a[0]["persistent_equal_domain_error_rate"], (1/3+1)/2)
        self.assertEqual(a[0]["class_domains_any_persistent_error"], 2)
        self.assertEqual(a[0]["class_domains_all_rows_persistent_error"], 1)
        self.assertEqual(a[1]["class_domains_all_rows_persistent_error"], 1)
        self.assertEqual(a[0]["mixed_rows"], 1)
        self.assertEqual(a[1]["mixed_rows"], 1)
        self.assertEqual(c[0]["unanimously_flagged"], 2)
        self.assertEqual(c[1]["unanimously_not_flagged"], 1)
        self.assertAlmostEqual(a[0]["anonymous_top_1pct_persistent_error_share"], .5)
        self.assertEqual(a[0]["single_row_class_domains"], 1)
        self.assertAlmostEqual(a[0]["anonymous_top_1pct_largest_domain_url_share"], 3/4)

    def test_zero_errors(self):
        y, d, _ = example()
        f = np.repeat(y[:, None].astype(bool), 10, axis=1)
        s, _, _ = p.class_diagnostics(y, d, f, "late_test", "fixed_0_5")
        for r in s:
            self.assertEqual(r["persistent_error_rows"], 0)
            self.assertIsNone(r["anonymous_top_1pct_persistent_error_share"])
            self.assertEqual(r["mean_equal_domain_error_rate"], 0)
            self.assertEqual(r["always_correct_rows"], r["rows"])

    def test_all_errors(self):
        y, d, _ = example()
        f = np.repeat((1-y)[:, None].astype(bool), 10, axis=1)
        s, _, _ = p.class_diagnostics(y, d, f, "late_test", "fixed_0_5")
        for r in s:
            self.assertEqual(r["persistent_error_rows"], r["rows"])
            self.assertEqual(r["persistent_equal_domain_error_rate"], 1)
            self.assertEqual(r["class_domains_all_rows_persistent_error"], r["class_domains"])

    def test_invalid_inputs(self):
        y, d, f = example()
        for bad in (f[:, :-1], f.astype(int)):
            with self.assertRaises(ValueError):
                p.class_diagnostics(y, d, bad, "early_test", "calibrated_cap")
        d[0] = ""
        with self.assertRaises(ValueError):
            p.class_diagnostics(y, d, f, "early_test", "calibrated_cap")

    def test_replay_tolerance_and_key_inventory(self):
        a = pd.DataFrame({"seed": [7, 42], "n": [3, 4], "rate": [.3, .4], "ranking": [.8, .8]})
        p.compare_tables(a, a.iloc[::-1], ["seed"], ["n"], ["rate"], ["ranking"])
        for col, value in (("n", 1), ("rate", .1), ("ranking", .5), ("seed", 11)):
            b = a.copy()
            b.loc[0, col] = value
            with self.assertRaises(ValueError):
                p.compare_tables(a, b, ["seed"], ["n"], ["rate"], ["ranking"])
        with self.assertRaises(ValueError):
            p.compare_tables(a, pd.concat([a.iloc[:1]]*2), ["seed"], ["n"])

    def test_freeze_replay(self):
        a = {"seeds": list(p.SEEDS),
             "thresholds": {str(s): {"fixed_0_5": .5, "calibrated_cap": .6} for s in p.SEEDS}}
        b = json.loads(json.dumps(a))
        p.check_freeze(a, b)
        b["thresholds"]["42"]["calibrated_cap"] = .61
        with self.assertRaises(ValueError):
            p.check_freeze(a, b)

    def test_conservation_and_plot(self):
        y, d, f = example()
        s, seeds, a = p.class_diagnostics(y, d, f, "early_test", "calibrated_cap")
        rows = [dict(period="early_test", policy="calibrated_cap", seed=seed,
                     fp=int(f[y==0, j].sum()), fn=int((~f[y==1, j]).sum()))
                for j, seed in enumerate(p.SEEDS)]
        m = pd.DataFrame(rows)
        p.check_diagnostics(pd.DataFrame(s), pd.DataFrame(seeds), m, pd.DataFrame(a))
        m.loc[0, "fp"] += 1
        with self.assertRaises(ValueError):
            p.check_diagnostics(pd.DataFrame(s), pd.DataFrame(seeds), m, pd.DataFrame(a))
        all_rows = []
        for period in p.PERIODS:
            for policy in p.POLICIES:
                all_rows.extend(p.class_diagnostics(y, d, f, period, policy)[0])
        with TemporaryDirectory() as tmp:
            out = Path(tmp)/"figure.png"
            p.plot(pd.DataFrame(all_rows), out)
            self.assertGreater(out.stat().st_size, 1000)

    def test_inventory_tamper(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"a.csv").write_text("test")
            m = {"outputs_sha256": {"a.csv": p.digest(root/"a.csv")}}
            p.check_inventory(root, m, {"a.csv"})
            (root/"a.csv").write_text("modified")
            with self.assertRaises(ValueError):
                p.check_inventory(root, m, {"a.csv"})
            with self.assertRaises(ValueError):
                p.check_inventory(root, m, {"b.csv"})

    def test_manifest_pin_rejects_wrong_original(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"manifest.json").write_text("{}")
            with self.assertRaises(ValueError):
                p.verify_reference(root, root)

    def test_finalize_rename_and_tamper(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root/"results"
            partial = root/"results.partial"
            partial.mkdir()
            for name in p.OUTPUTS:
                (partial/name).write_text("fixture")
            snapshot = p.reviewed_snapshot()
            p.write_json(partial/"freeze_before_tests.json", {"reviewed_execution": snapshot})
            manifest = dict(phase="11", phase10_manifest_sha256=p.PHASE10_SHA,
                            all_phase10_replay_checks_passed=True, **snapshot,
                            phase9_manifest_sha256=p.PHASE9_SHA, calibration_replay_rows=20,
                            test_replay_rows=40, agreement_replay_rows=8, fits_completed=10,
                            test_tuning=False, embedded_urls_visited=False,
                            freeze_sha256=p.digest(partial/"freeze_before_tests.json"),
                            outputs_sha256={name:p.digest(partial/name) for name in p.OUTPUTS})
            p.write_json(partial/"manifest.json", manifest)
            (partial/"comparison.png").write_text("tampered")
            with self.assertRaises(ValueError):
                p.finalize(dest)
            self.assertFalse(dest.exists())
            (partial/"comparison.png").write_text("fixture")
            rename = Path.rename
            attempts = []
            def retry(path, target):
                attempts.append(path)
                if len(attempts) == 1:
                    raise PermissionError("synthetic lock")
                return rename(path, target)
            with patch.object(Path, "rename", retry), patch.object(p.time, "sleep"):
                p.finalize(dest)
            self.assertEqual(len(attempts), 2)
            self.assertTrue(dest.is_dir())
            self.assertFalse(partial.exists())


    def test_top_1pct_more_than_one(self):
        d0 = ["g0"]*3 + ["g1"]*2 + [f"g{i}" for i in range(2, 101)]
        y = np.array([0]*len(d0)+[1])
        d = np.array(d0+["other"])
        f = np.ones((len(d), 10), dtype=bool)
        a, _, _ = p.class_diagnostics(y, d, f, "early_test", "calibrated_cap")
        self.assertEqual(a[0]["class_domains"], 101)
        self.assertEqual(a[0]["single_row_class_domains"], 99)
        self.assertEqual(a[0]["anonymous_top_1pct_domain_count"], 2)
        self.assertAlmostEqual(a[0]["anonymous_top_1pct_largest_domain_url_share"], 5/104)
        self.assertAlmostEqual(a[0]["anonymous_top_1pct_persistent_error_share"], 5/104)

    def test_review_pin_and_change(self):
        self.assertEqual(p.reviewed_snapshot()["protocol_version"], "1.1")
        with TemporaryDirectory() as tmp:
            protocol, pin = Path(tmp)/"protocol", Path(tmp)/"pin"
            protocol.write_text("synthetic")
            p.write_json(pin, dict(protocol_version="1.1", code_sha256=p.digest(p.__file__),
                                   protocol_sha256=p.digest(protocol),
                                   phase10_manifest_sha256=p.PHASE10_SHA))
            with patch.object(p,"PROTOCOL",protocol), patch.object(p,"REVIEW_PIN",pin):
                snapshot = p.reviewed_snapshot()
                p.check_snapshot(snapshot)
                protocol.write_text("changed")
                with self.assertRaises(ValueError):
                    p.check_snapshot(snapshot)
                with self.assertRaises(ValueError):
                    p.reviewed_snapshot()

    def test_acknowledgement_blocks_evaluation(self):
        with patch.object(p, "verify_reference", return_value=({}, {})), \
             patch.object(p, "evaluate") as evaluate, \
             patch.object(p.sys, "argv", ["phase11", "evaluate"]):
            self.assertEqual(p.main(), 1)
            evaluate.assert_not_called()


def simulated_evaluation(path, *, extra=False, change_protocol=None):
    """Route a small synthetic cohort through the actual orchestration.
    Stubbed helper models and metrics make this a control-flow check, not
    a model or real-data reproduction test.
    """
    root = Path(path)
    y, domains, flags = example()
    scores = np.where(flags, .8, .1)
    scores[0,0] = .5  # tie at fixed threshold
    scores[1,0] = .6  # tie at calibrated threshold
    frozen = {"all_models_frozen": True, "test_predictions_run": False,
              "representation": p.REP, "seeds": list(p.SEEDS), "features": ["numeric"],
              "thresholds": {str(s): {"fixed_0_5": .5, "calibrated_cap": .6} for s in p.SEEDS}}
    roles = {role: pd.DataFrame(dict(y=y, domain=domains,
                                   url=[f"{role}-fixture-{i}" for i in range(len(y))]))
             for role in ("fit","calibration",*p.PERIODS)}
    cohorts = [dict(role=role, rows=len(y), benign_rows=int((y==0).sum()),
                    phishing_rows=int((y==1).sum()), benign_domains=len(set(domains[y==0])),
                    phishing_domains=len(set(domains[y==1]))) for role in roles]
    ref = dict(release={"synthetic": True}, versions={"synthetic": True},
               cohorts=cohorts, phase9_audit_sha256="synthetic")
    calls = {"fit":0, "score":0}
    args = SimpleNamespace(out=str(root/"results"), phase9_dir="old9", data_dir="unused",
                           audit_dir="unused", original_dir="unused", phase8_dir="unused",
                           reference=str(root/"reference"))
    folder = Path(args.reference)
    folder.mkdir()
    partial = root/"results.partial"

    def measure(labels, values, threshold):
        pred = values >= threshold
        tn = int(((labels==0)&~pred).sum())
        fp = int(((labels==0)&pred).sum())
        fn = int(((labels==1)&~pred).sum())
        tp = int(((labels==1)&pred).sum())
        rec, fpr = tp/(tp+fn), fp/(tn+fp)
        return dict(rows=len(labels), phishing_rows=int(labels.sum()), tn=tn, fp=fp, fn=fn, tp=tp,
                    accuracy=(tn+tp)/len(labels), precision=tp/max(tp+fp,1), recall=rec,
                    f1=2*tp/max(2*tp+fp+fn,1), fpr=fpr, balanced_accuracy=(rec+1-fpr)/2,
                    roc_auc=.5, average_precision=.5)
    cal, metrics, agreement = [], [], []
    for policy in p.POLICIES:
        t = frozen["thresholds"]["42"][policy]
        for j, seed in enumerate(p.SEEDS):
            row = dict(seed=seed, representation=p.REP, policy=policy, threshold=t,
                       **measure(y,scores[:,j],t))
            cal.append(row)
            for period in p.PERIODS:
                metrics.append(dict(period=period, **row))
        for period in p.PERIODS:
            _, _, a = p.class_diagnostics(y,domains,scores>=t,period,policy)
            agreement.extend(a)
    cal_table = pd.DataFrame(cal)
    for table, name in ((cal_table,"calibration_metrics.csv"), (pd.DataFrame(metrics),"seed_metrics.csv"),
                        (pd.DataFrame(agreement),"decision_agreement.csv")):
        table.to_csv(folder/name,index=False)

    class Model:
        def __init__(self,j): self.j=j
        def predict_proba(self,X):
            calls["score"] += 1
            assert p.read_json(partial/"freeze_before_tests.json")["status"] == "all_development_replays_verified"
            assert not (partial/"development_replay").exists()
            return np.column_stack([1-scores[:,self.j],scores[:,self.j]])

    def fit(fit, cal, scratch, start):
        calls["fit"] += 1
        assert fit is roles["fit"] and cal is roles["calibration"]
        assert scratch == partial/"development_replay"
        assert p.read_json(partial/"freeze_before_tests.json")["status"] == "before_development_replay"
        p.write_json(scratch/"freeze_before_tests.json",frozen)
        if extra:
            (scratch/"unexpected.txt").write_text("synthetic extra")
        if change_protocol:
            change_protocol.write_text("changed during synthetic run")
        return {seed:Model(j) for j,seed in enumerate(p.SEEDS)}, frozen, cal_table

    def destination(name):
        return Path(name), Path(name+".partial")

    p10 = SimpleNamespace(verify_reference=lambda _: (ref,None,None,None),fit_and_freeze=fit)
    prev = SimpleNamespace(load_reviewed=lambda *args: (roles,ref))
    p5 = SimpleNamespace(destination=destination, log=lambda *args: None,
                        representation_matrix=lambda urls,rep: pd.DataFrame({"numeric":np.zeros(len(urls))}))
    p6 = SimpleNamespace(measurements=measure)
    return args, ref, frozen, (p10,prev,p5,p6), calls


class TestOrchestration(unittest.TestCase):
    def test_complete_synthetic_orchestration(self):
        with TemporaryDirectory() as tmp:
            args, ref, frozen, helpers, calls = simulated_evaluation(tmp)
            p.evaluate(args,ref,frozen,helpers=helpers)
            out = Path(args.out)
            self.assertEqual(calls,{"fit":1,"score":20})
            self.assertEqual(set(x.name for x in out.iterdir()),p.OUTPUTS|{"manifest.json"})
            m = p.read_json(out/"manifest.json")
            self.assertEqual(m["calibration_replay_rows"],20)
            self.assertEqual(m["test_replay_rows"],40)
            self.assertEqual(m["agreement_replay_rows"],8)
            self.assertEqual(p.read_json(out/"freeze_before_tests.json")["reviewed_execution"],p.reviewed_snapshot())
            p.check_inventory(out,m,p.OUTPUTS)

    def test_unexpected_helper_output_blocks_before_scoring(self):
        with TemporaryDirectory() as tmp:
            args, ref, frozen, helpers, calls = simulated_evaluation(tmp,extra=True)
            with self.assertRaisesRegex(ValueError,"Unexpected development replay artifacts"):
                p.evaluate(args,ref,frozen,helpers=helpers)
            self.assertEqual(calls,{"fit":1,"score":0})
            self.assertTrue((Path(tmp)/"results.partial/development_replay/unexpected.txt").is_file())

    def test_changed_protocol_blocks_before_scoring(self):
        with TemporaryDirectory() as tmp:
            protocol, pin = Path(tmp)/"protocol", Path(tmp)/"pin"
            protocol.write_text("synthetic")
            p.write_json(pin,dict(protocol_version="1.1", code_sha256=p.digest(p.__file__),
                                  protocol_sha256=p.digest(protocol),phase10_manifest_sha256=p.PHASE10_SHA))
            with patch.object(p,"PROTOCOL",protocol), patch.object(p,"REVIEW_PIN",pin):
                args,ref,frozen,helpers,calls = simulated_evaluation(tmp,change_protocol=protocol)
                with self.assertRaisesRegex(ValueError,"Hash changed"):
                    p.evaluate(args,ref,frozen,helpers=helpers)
                self.assertEqual(calls,{"fit":1,"score":0})
                self.assertFalse(Path(args.out).exists())


if __name__ == "__main__":
    unittest.main()
