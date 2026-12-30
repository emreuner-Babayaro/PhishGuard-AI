"""Phase 6 tests: synthetic reserved test domains; no real predictions."""
import json
import socket
import time
from pathlib import Path
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier
from phishguard import phase5 as p5, phase6 as p6
from phishguard.data import canonical


@pytest.fixture(autouse=True)
def prohibit_dns(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: pytest.fail("Network attempted"))


def sample_frames():
    out = {}
    for s in p5.SOURCES:
        d = pd.DataFrame([(f"https://{s}-{i}.test/x", i % 2) for i in range(100)], columns=["url", "y"])
        d["key"] = d.url.map(canonical)
        out[s] = p5.indexed(d)
    return out


def test_cap_ties_and_boundary_one():
    scores = np.array([1.0]*3+[0.6]*17)
    t = p6.threshold_for_cap(scores)
    assert t > 1 and sum(scores >= t) == 0
    scores = np.arange(20)/20
    t = p6.threshold_for_cap(scores)
    assert sum(scores >= t) == 1
    with pytest.raises(ValueError):
        p6.threshold_for_cap([])
    with pytest.raises(ValueError):
        p6.threshold_for_cap([float("nan")])


def test_worst_source_cap_controls_each_source():
    y = np.tile(np.repeat([0, 1], 20), 2)
    src = np.repeat(["a", "b"], 40)
    p = np.r_[np.linspace(.1, .7, 20), np.repeat(.9, 20),
              np.linspace(.2, .9, 20), np.repeat(.8, 20)]
    th, ind = p6.pick_thresholds(y, p, src)
    assert th["worst_source_cap"] == max(ind.values())
    assert th["worst_source_cap"] >= th["pooled_cap"]
    for s in ("a", "b"):
        g = (y == 0)&(src == s)
        assert np.mean(p[g] >= th["worst_source_cap"]) <= .05


def test_grouped_partitions_have_no_leakage():
    f = sample_frames()
    old, _ = p5.build_plans(f, minimum=2)
    plans, rows = p6.create_splits(f, old, minimum=2)
    assert len(rows) == 15
    assert all(r["eligible"] for r in rows)
    for target, plan in plans.items():
        fit = pd.concat([f[s].iloc[idx] for s, idx in plan["fit"].items()])
        cal = pd.concat([f[s].iloc[idx] for s, idx in plan["calibration"].items()])
        test = f[target].iloc[plan["test"]]
        p5.assert_isolated(fit, cal)
        p5.assert_isolated(fit, test)
        p5.assert_isolated(cal, test)
        assert np.array_equal(plan["test"], old[target]["test"])


def test_metrics_are_correct_even_if_no_flags():
    y = [0, 0, 1, 1]
    scores = [.1, .9, .6, 1]
    a = p6.measurements(y, scores, np.nextafter(1., np.inf))
    assert (a["tn"],a["fp"],a["fn"],a["tp"]) == (2,0,2,0)
    assert a["recall"] == a["fpr"] == 0
    b = p6.measurements(y, scores, .5)
    assert b["roc_auc"] == a["roc_auc"] and b["average_precision"] == a["average_precision"]
    assert b["tp"] == 2 and b["fp"] == 1


def test_synthetic_six_fits_and_policy_records(tmp_path):
    f = sample_frames()
    old, _ = p5.build_plans(f, minimum=2)
    plans, _ = p6.create_splits(f, old, minimum=2)
    t, c, th = p6.experiments(f, plans, time.perf_counter(), tmp_path,
                    factory=lambda: RandomForestClassifier(n_estimators=3, random_state=42, n_jobs=1))
    assert len(t) == 18 and len(c) == 54 and len(th) == 18
    assert len(list(tmp_path.glob("threshold_*.json"))) == 6
    for (target, rep), g in t.groupby(["held_out","representation"]):
        assert g.roc_auc.nunique() == 1 and g.average_precision.nunique() == 1
        assert g.rows.nunique() == 1
        cap = c[(c.held_out == target)&(c.representation == rep)&(c.policy == "worst_source_cap")]
        assert (cap.fpr <= .05 + 1e-12).all()
        freeze = json.loads((tmp_path/f"threshold_{target}_{rep}.json").read_text())
        assert not freeze["target_predictions_run"]


def test_audit_block_on_tampering(tmp_path, monkeypatch):
    f = sample_frames()
    old, _ = p5.build_plans(f, minimum=2)
    plans, rows = p6.create_splits(f, old, minimum=2)
    audit = {"eligible": True, "cohorts": rows, "training_run": False}
    monkeypatch.setattr(p6, "audit_inputs", lambda *args: (f, plans, audit))
    monkeypatch.setattr(p6, "experiments", lambda *args: pytest.fail("training must not run"))
    a, o = tmp_path/"audit", tmp_path/"out"
    p6.run("audit", {}, audit_dir=a, out=o)
    p5.write_json(a/"audit.json", {**audit, "eligible": False})
    with pytest.raises(ValueError, match="differs"):
        p6.run("evaluate", {}, audit_dir=a, out=o)
    assert not o.exists()


def test_thresholds_do_not_depend_on_phishing_scores():
    y = np.tile(np.repeat([0, 1], 20), 2)
    src = np.repeat(["a", "b"], 40)
    scores = np.linspace(0, 1, len(y))
    first, _ = p6.pick_thresholds(y, scores, src)
    scores[y == 1] = 0
    second, _ = p6.pick_thresholds(y, scores, src)
    assert first == second


def test_successful_synthetic_evaluation_writes_only_aggregates(tmp_path, monkeypatch):
    f = sample_frames()
    old, _ = p5.build_plans(f, minimum=2)
    plans, rows = p6.create_splits(f, old, minimum=2)
    audit = {"eligible": True, "cohorts": rows, "training_run": False}
    monkeypatch.setattr(p6, "audit_inputs", lambda *args: (f, plans, audit))
    orig = p6.experiments
    monkeypatch.setattr(p6, "experiments", lambda f, plans, start, tmp: orig(
        f, plans, start, tmp, factory=lambda: RandomForestClassifier(n_estimators=3, random_state=42, n_jobs=1)))
    a, o = tmp_path/"audit", tmp_path/"results"
    p6.run("audit", {}, audit_dir=a, out=o)
    p6.run("evaluate", {}, audit_dir=a, out=o)
    m = json.loads((o/"manifest.json").read_text())
    assert m["fits_completed"] == 6 and m["policy_evaluations"] == 18
    assert all(p5.digest(o/name) == h for name, h in m["outputs_sha256"].items())
    assert not list(o.glob("*.joblib"))
    assert len(list(o.glob("threshold_*.json"))) == 6
    with pytest.raises(FileExistsError):
        p6.run("evaluate", {}, audit_dir=a, out=o)
