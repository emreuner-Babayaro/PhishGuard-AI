import json
import time
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from phishguard import phase7 as p
from phishguard import phase7_audit as a
from phishguard import phase5 as p5
from phishguard import phase6 as p6
from phishguard.data import canonical


def toy():
    frames = {}
    for i, s in enumerate(p5.SOURCES):
        d = pd.DataFrame([(f"https://domain-{i}-{j}.example.com/{'a' if j%2 else 'b'}", j % 2)
                          for j in range(60)], columns=["url", "y"])
        # Make registrable domains distinct instead of one example.com group.
        d.url = [f"https://example-{i}-{j}.com/{'a' if j%2 else 'b'}" for j in range(60)]
        d["key"] = d.url.map(canonical)
        frames[s] = p5.indexed(d)
    t = pd.DataFrame([(f"https://heldout-{j}.org/path", j % 2)
                      for j in range(20)], columns=["url", "y"])
    t["key"] = t.url.map(canonical)
    frames[a.TARGET] = p5.indexed(t)
    plan, cohorts, _ = a.build_plan(frames, minimum=1)
    assert all(row["eligible"] for row in cohorts)
    return frames, plan


def fake_forest():
    return RandomForestClassifier(n_estimators=5, min_samples_leaf=2, random_state=42, n_jobs=1)


def freeze(tmp_path):
    frames, plan = toy()
    results = tmp_path/"results"; results.mkdir()
    private = tmp_path/"private"; private.mkdir()
    sources = {s: frames[s] for s in p5.SOURCES}
    source_plan = {r: plan[r] for r in ("fit", "calibration")}
    cal, thresholds = p.fit_and_freeze(sources, source_plan, results, private,
                                      time.perf_counter(), factory=fake_forest)
    return frames[a.TARGET].iloc[plan["test"]], results, private, cal, thresholds


def test_all_models_frozen_and_all_results(tmp_path):
    target, results, private, cal, thresholds = freeze(tmp_path)
    f = json.loads((results/"freeze_before_target.json").read_text())
    assert f["models_frozen"] == 2 and not f["target_predictions_run"]
    assert set(f["representations"]) == set(p5.REPS)
    assert len(cal) == 24 and len(thresholds) == 6
    assert all(cal.loc[cal.policy == "worst_source_cap", "fpr"] <= .05)
    assert all(cal.loc[(cal.policy == "pooled_cap") & (cal.calibration_source == "all"), "fpr"] <= .05)
    table = p.score_target(target, results, private, time.perf_counter())
    assert len(table) == 6 and table.primary.sum() == 1
    assert set(table.rows) == {20}
    assert table.groupby("representation").roc_auc.nunique().eq(1).all()
    assert table.groupby("representation").average_precision.nunique().eq(1).all()
    summary = p.primary_summary(table)
    assert summary["primary_representation"] == "host_lexical"
    assert summary["primary_policy"] == "worst_source_cap"
    assert summary["external_fpr_cap_met"] == (summary["primary"]["fpr"] <= .05)
    p.plot(table, results/"comparison.png")
    assert (results/"comparison.png").stat().st_size > 0


def test_fit_refuses_target_in_source_frames(tmp_path):
    frames, plan = toy()
    with pytest.raises(ValueError, match="Only the three prior"):
        p.fit_and_freeze(frames, plan, tmp_path, tmp_path, time.perf_counter(), factory=fake_forest)


def test_target_scoring_refuses_tampered_record(tmp_path):
    target, results, private, *_ = freeze(tmp_path)
    record = results/"threshold_host_lexical.json"
    record.write_text(record.read_text()+"\n")
    with pytest.raises(ValueError, match="Frozen threshold"):
        p.score_target(target, results, private, time.perf_counter())


def test_target_scoring_refuses_missing_model(tmp_path):
    target, results, private, *_ = freeze(tmp_path)
    (private/"host_lexical.joblib").unlink()
    with pytest.raises(OSError):
        p.score_target(target, results, private, time.perf_counter())


def test_pinned_audit_and_explicit_mapping_consent():
    audit = {"eligible": True, "training_run": False, "predictions_run": False,
             "primary_representation": a.PRIMARY_REPRESENTATION, "primary_policy": a.PRIMARY_POLICY,
             "cohorts": [{"source": s, "role": r, "rows": nr, "phishing_rows": nph,
                          "ordered_index_sha256": h}
                         for (s,r), (nr,nph,h) in p.REVIEWED_PARTITIONS.items()]}
    p.check_reviewed(audit)
    audit["cohorts"][0]["rows"] -= 1
    with pytest.raises(ValueError, match="Partition identities"):
        p.check_reviewed(audit)
    with pytest.raises(ValueError, match="label evidence"):
        p.run({}, "", "", "", accept_count_inferred_labels=False)
