"""Synthetic fixtures only; no real experiments or network in this suite."""
import json
import socket
import time

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from phishguard.data import canonical
from phishguard.phase3_features import feature_sets
from phishguard import phase5 as p5


@pytest.fixture(autouse=True)
def deny_network(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", fail)


def frame(rows):
    d = pd.DataFrame(rows, columns=["url", "y"])
    d["key"] = d.url.map(canonical)
    return p5.indexed(d)


def sources():
    # Unique registrable domains, both classes and enough rows for fixture coverage.
    result = {}
    for s in p5.SOURCES:
        rows = [(f"https://{s}-{i}.test/page", i % 2) for i in range(10)]
        result[s] = frame(rows)
    return result


def test_shared_domain_and_loose_overlap_removed():
    f = sources()
    f["phiusiil"] = frame([*zip(f["phiusiil"].url, f["phiusiil"].y),
                         ("https://example.com/item", 0),
                         ("https://dup-shared.test/path", 0)])
    f["phishstorm"] = frame([*zip(f["phishstorm"].url, f["phishstorm"].y),
                            ("http://dup-shared.test/path", 1)])
    f["urlphish"] = frame([*zip(f["urlphish"].url, f["urlphish"].y),
                          ("https://www.example.com/other", 1)])
    plans, records = p5.build_plans(f, minimum=2)
    q = plans["urlphish"]
    assert all(r["eligible"] for r in records)
    assert len(q["test"]) == 10
    assert q["target_overlap"]["domain"] == 1
    assert q["train_cross_source_removed"] == {"phiusiil": 1, "phishstorm": 1}
    for s in q["sources"]:
        p5.assert_isolated(f[s].iloc[q["train"][s]], f["urlphish"].iloc[q["test"]])
    assert not set(f["phiusiil"].iloc[q["train"]["phiusiil"]].loose_key) & set(f["phishstorm"].iloc[q["train"]["phishstorm"]].loose_key)


def test_empty_coverage_blocks_partition():
    f = sources()
    _, records = p5.build_plans(f, minimum=100)
    assert not any(r["eligible"] for r in records)


def test_equal_class_source_weight():
    y = np.array([0, 0, 0, 1, 0, 1, 1])
    src = np.array(["a", "a", "a", "a", "b", "b", "b"])
    w = p5.fit_weights(y, src)
    assert np.isclose(w.sum(), len(y))
    for s in ("a", "b"):
        for cls in (0, 1):
            assert np.isclose(w[(src == s)&(y == cls)].sum(), len(y)/4)
    with pytest.raises(ValueError):
        p5.fit_weights([0, 0, 1], ["a", "a", "b"])


def test_representation_matches_previous_code():
    urls = ["https://example.org/sample", "another.test/a?value=3"]
    old = feature_sets(urls)
    for rep in p5.REPS:
        pd.testing.assert_frame_equal(old[rep], p5.representation_matrix(urls, rep))


def test_synthetic_full_18_fits_and_contrasts():
    f = sources()
    plans, _ = p5.build_plans(f, minimum=2)
    t = p5.experiments(f, plans, time.perf_counter(), factory=lambda: RandomForestClassifier(n_estimators=3, random_state=42, n_jobs=1))
    assert len(t) == 18
    assert (t.test_rows == 10).all()
    assert (t.test_phishing_rows == 5).all()
    assert ((t.tn + t.fp + t.fn + t.tp) == t.test_rows).all()
    assert t.groupby(["held_out", "representation"]).training_source_count.apply(list).apply(lambda x: x == [1, 1, 2]).all()
    c = p5.contrasts(t)
    assert len(c) == 12
    assert c.pooled_minus_single_fpr.between(-1, 1).all()


def test_audit_requires_exact_match_before_fit(tmp_path, monkeypatch):
    audit_dir, out = tmp_path/"audit", tmp_path/"results"
    f = sources()
    plans, records = p5.build_plans(f, minimum=2)
    audit = {"eligible": True, "cohorts": records, "training_run": False}
    monkeypatch.setattr(p5, "audit_data", lambda paths, start: (f, plans, audit))
    monkeypatch.setattr(p5, "experiments", lambda *args: pytest.fail("Training must not run during audit or changed audit"))
    p5.run("audit", {}, audit_dir, out)
    assert not out.exists()
    assert not json.loads((audit_dir/"audit.json").read_text())["training_run"]
    tampered = {**audit, "eligible": False}
    p5.write_json(audit_dir/"audit.json", tampered)
    with pytest.raises(ValueError, match="differs"):
        p5.run("evaluate", {}, audit_dir, out)
    assert not out.exists()


def test_ineligible_and_existing_directories_block_training(tmp_path, monkeypatch):
    audit_dir, out = tmp_path/"audit", tmp_path/"results"
    audit_dir.mkdir()
    audit = {"eligible": False, "training_run": False}
    p5.write_json(audit_dir/"audit.json", audit)
    monkeypatch.setattr(p5, "audit_data", lambda *args: ({}, {}, audit))
    monkeypatch.setattr(p5, "experiments", lambda *args: pytest.fail("Unexpected training"))
    with pytest.raises(ValueError, match="Coverage"):
        p5.run("evaluate", {}, audit_dir, out)
    out.mkdir()
    with pytest.raises(FileExistsError):
        p5.run("evaluate", {}, audit_dir, out)


def test_synthetic_completed_run_writes_only_aggregate_artifacts(tmp_path, monkeypatch):
    f = sources()
    plans, records = p5.build_plans(f, minimum=2)
    audit = {"eligible": True, "cohorts": records, "training_run": False}
    monkeypatch.setattr(p5, "audit_data", lambda *args: (f, plans, audit))
    original_experiments = p5.experiments
    monkeypatch.setattr(p5, "experiments", lambda frames, plans, start: original_experiments(
        frames, plans, start, factory=lambda: RandomForestClassifier(n_estimators=3, random_state=42, n_jobs=1)))
    a, r = tmp_path/"audit", tmp_path/"results"
    old = tmp_path/"prior_results"
    old.mkdir()
    (old/"manifest.json").write_text("unchanged")
    p5.run("audit", {}, a, r)
    p5.run("evaluate", {}, a, r)
    assert sorted(x.name for x in r.iterdir()) == ["cohorts.csv", "comparison.png", "contrasts.csv", "manifest.json", "metrics.csv"]
    manifest = json.loads((r/"manifest.json").read_text())
    assert manifest["fits_completed"] == 18 and manifest["training_run"]
    assert not manifest["models_saved"]
    assert all(p5.digest(r/name) == h for name, h in manifest["outputs_sha256"].items())
    assert (old/"manifest.json").read_text() == "unchanged"
    assert not (r.with_name("results.partial")).exists()
