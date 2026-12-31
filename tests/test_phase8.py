import copy
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from phishguard import phase8 as p
from phishguard import phase7 as p7
from phishguard import phase6 as p6
from phishguard import phase5 as p5
from test_phase7 import toy, fake_forest


def example():
    y = np.array([0,0,0,1,1,1,0,1])
    domain = ["large","large","large","large","b","c","d","d"]
    scores = {r: np.array([.7,.7,.7,.9,.9,.4,.1,.8]) for r in p5.REPS}
    thresholds = {r: dict(zip(p6.POLICIES, (.5,.75,.85))) for r in p5.REPS}
    return y, domain, scores, thresholds


def test_counts_and_mixed_groups():
    y, d, s, t = example()
    c = p.cluster_counts(y,d,s,t)
    assert c.shape == (4,6,4)
    for j,(rep,pol) in enumerate(p.CONFIGS):
        m = p6.measurements(y,s[rep],t[rep][pol])
        assert np.array_equal(c[:,j,:].sum(axis=0), [m[k] for k in p.COUNTS])
    assert all(c.sum(axis=(0,2)) == len(y))


def test_cluster_bootstrap_is_paired_and_deterministic():
    c = p.cluster_counts(*example())
    b = p.bootstrap_counts(c,draws=200,seed=8,batch=16)
    assert len(b) > 0
    assert np.array_equal(b,p.bootstrap_counts(c,draws=200,seed=8,batch=16))
    assert np.array_equal(b[:,0,:],b[:,3,:])
    assert np.all(b[:,:,:2].sum(axis=2) == b[:,0,:2].sum(axis=1)[:,None])
    assert np.all(b[:,:,2:].sum(axis=2) == b[:,0,2:].sum(axis=1)[:,None])
    # all 3 FPs of "large" occur together, as whole-domain multiplicities.
    assert np.all(b[:,0,1]%3 == 0)
    ci, delta = p.intervals(c,b)
    assert len(ci) == 30 and len(delta) == 5
    assert delta.loc[delta.metric == "fpr","estimate"].iloc[0] == -.75
    assert np.all(ci.lower_95 <= ci.upper_95)


def test_domain_weighting_and_concentration():
    c = p.cluster_counts(*example())
    d = p.domain_summary(c)
    a = d[(d.representation=="host_lexical")&(d.policy=="fixed_0_5")&(d["class"]=="legitimate")].iloc[0]
    assert a.class_domains == 2 and a.class_rows == 4
    assert a.url_weighted_metric == .75 and a.equal_domain_metric == .5
    assert a.top_1pct_error_share == 1.
    assert not set(d.columns).intersection({"domain","url","row_id","score"})


def test_prevalence_scenarios():
    c = p.cluster_counts(*example())
    df = p.prevalence_scenarios(c)
    assert len(df) == 24
    assert np.allclose(df[["expected_fp","expected_fn","expected_tp","expected_tn"]].sum(axis=1),10000)
    row = df[(df.representation=="host_lexical")&(df.policy=="fixed_0_5")&(df.assumed_prevalence==.01)].iloc[0]
    assert row.expected_fp == 7425 and row.expected_tp == 75
    assert row.cost_fp_plus_10fn == 7675


def test_invalid_cluster_inputs():
    y,d,s,t = example()
    with pytest.raises(ValueError):
        p.cluster_counts(y,[None]*8,s,t)
    s[p5.REPS[0]][0] = np.nan
    with pytest.raises(ValueError):
        p.cluster_counts(y,d,s,t)


def test_discard_class_missing_draws_and_zero_denominators():
    c = np.zeros((2,6,4),int)
    c[0,:,0] = 3
    c[1,:,2] = 4
    b = p.bootstrap_counts(c,draws=60,seed=13)
    assert 0 < len(b) < 60
    assert (p.rates(b)["precision"] == 0).all()
    assert (p.rates(b)["f1"] == 0).all()


def test_compare_metrics_gate():
    y,d,s,t = example()
    rows = [{"representation":r,"policy":pol,"threshold":t[r][pol],
             **p6.measurements(y,s[r],t[r][pol])} for r,pol in p.CONFIGS]
    a = pd.DataFrame(rows)
    assert p.compare_metrics(a,a,("representation","policy")) == 6
    b = a.copy(); b.loc[0,"roc_auc"] += 1e-7
    assert p.compare_metrics(a,b,("representation","policy")) == 6
    b.loc[0,"fp"] += 1
    with pytest.raises(ValueError,match="Replay differs"):
        p.compare_metrics(a,b,("representation","policy"))
    with pytest.raises(ValueError,match="Duplicate"):
        p.compare_metrics(a,pd.concat([a,a]),("representation","policy"))


def test_reference_hash_gate(tmp_path):
    # Genuine reference is bundled in the earlier public package, never modified.
    root = Path(__file__).parents[1]
    m, a, original = p.verify_reference(root/"results_phase7",root/"results_phase7_audit")
    assert m["fits_completed"] == 2 and a["eligible"]
    rep = p5.REPS[0]
    replay = copy.deepcopy(original)
    replay["representations"][rep]["model_sha256"] = "different"
    assert not p.compare_freeze(original,replay)[rep]["model_bytes_match"]
    replay["representations"][rep]["thresholds"]["fixed_0_5"] = .55
    with pytest.raises(ValueError,match="threshold differs"):
        p.compare_freeze(original,replay)
    (tmp_path/"manifest.json").write_text("{}")
    with pytest.raises(ValueError,match="exact original"):
        p.verify_reference(tmp_path,root/"results_phase7_audit")


def test_synthetic_replay_to_analysis(tmp_path):
    frames, plan = toy()
    tmp = tmp_path/"temp"; tmp.mkdir()
    private = tmp_path/"models"; private.mkdir()
    cal, thresholds = p7.fit_and_freeze({s: frames[s] for s in p5.SOURCES},
                                       {r:plan[r] for r in ("fit","calibration")},
                                       tmp,private,time.perf_counter(),factory=fake_forest)
    original = json.loads((tmp/"freeze_before_target.json").read_text())
    target = frames["wangchuk"].iloc[plan["test"]]
    table,scores = p.score_recreated(target,original,original,tmp,private,time.perf_counter())
    phase7_table = p7.score_target(target,tmp,private,time.perf_counter())
    assert p.compare_metrics(phase7_table,table,("representation","policy")) == 6
    th = {r: original["representations"][r]["thresholds"] for r in p5.REPS}
    c = p.cluster_counts(target.y,target.domain,scores,th)
    ci, delta = p.intervals(c,p.bootstrap_counts(c,draws=100,seed=5))
    p.plot(ci,tmp_path/"example.png")
    assert (tmp_path/"example.png").stat().st_size > 0
    assert len(cal)==24 and len(thresholds)==6 and len(p.domain_summary(c))==12


def test_no_mapping_consent_or_overwrite(tmp_path):
    with pytest.raises(ValueError,match="explicit acceptance"):
        p.run({},"","","",tmp_path)
    with pytest.raises(FileExistsError):
        p.run({},"","","",tmp_path,True)
