from pathlib import Path
import pandas as pd
import numpy as np
import pytest

from phishguard import phase7_audit as p7
from phishguard.data import canonical, validate
from phishguard import phase5 as p5
from phishguard.phase3b import clean_urlphish


def indexed(rows):
    d = pd.DataFrame(rows, columns=["url", "y"])
    d["key"] = d.url.map(canonical)
    return p5.indexed(d)


def synthetic_sources():
    frames = {}
    for i, src in enumerate(p5.SOURCES):
        frames[src] = indexed([(f"https://example{i}-{j}.com", j % 2)
                              for j in range(30)] +
                             [("https://duplicate.example.net/page", i % 2)])
    frames[p7.TARGET] = indexed(
        [(f"https://heldout-{j}.org", j % 2) for j in range(16)] +
        [("http://www.example0-0.com/new", 0),
         ("https://duplicate.example.net/another", 1)])
    return frames


def test_source_label_inversion(tmp_path):
    d, _ = validate(pd.DataFrame({"URL": ["https://example.com", "https://example.net"], "label": [1, 0]}))
    assert d.y.tolist() == [0, 1]
    target = tmp_path/"sample.csv"
    target.write_text("URL,Label\nhttps://example.com,0\nhttps://example.net,1\n", encoding="utf-8")
    e, _ = clean_urlphish(target, expected_counts={0: 1, 1: 1})
    assert e.y.tolist() == [0, 1]


def test_root_check_not_ground_truth_and_no_raw_url():
    f = indexed([("https://www.google.com", 0), ("http://google.com/", 1),
                 ("https://google.com/search", 1), ("https://google.com:443/", 1),
                 ("https://google.com/?secret=x", 1), ("https://other.example", 1)])
    count = next(r for r in p7.root_matches(f) if r["known_root_host"] == "google.com")
    assert count["internal_0_legitimate"] == 1
    assert count["internal_1_phishing"] == 1
    assert "secret" not in str(p7.root_matches(f))


def test_target_excludes_every_prior_source_including_removed_duplicate():
    f = synthetic_sources()
    plan, cohorts, overlap = p7.build_plan(f, minimum=1)
    assert len(plan["test"]) == 16
    assert overlap[-1]["any_overlap_rows"] == 2
    for src in p5.SOURCES:
        i = np.concatenate([plan["fit"][src], plan["calibration"][src]])
        assert 30 not in i
    assert all(row["eligible"] for row in cohorts)


def test_training_indices_independent_of_target():
    f = synthetic_sources()
    old, _, _ = p7.build_plan(f, minimum=1)
    f[p7.TARGET] = indexed([("https://new.example.org", 0), ("https://newer.example.net", 1)])
    new, _, _ = p7.build_plan(f, minimum=1)
    for role in ("fit", "calibration"):
        for s in p5.SOURCES:
            assert np.array_equal(old[role][s], new[role][s])


def test_ineligible_primary_is_reported():
    f = synthetic_sources()
    f[p7.TARGET] = indexed([("http://example0-0.com", 0), ("https://example1-1.com", 1)])
    p, c, _ = p7.build_plan(f, minimum=1)
    assert len(p["test"]) == 0
    assert not c[-1]["eligible"]


def test_recorded_previous_phase_matches():
    ref = Path(__file__).parents[1] / "results_phase6"
    if not (ref / "manifest.json").is_file():
        pytest.skip("Previous Phase 6 artifact unavailable")
    assert p7.verify_previous(ref)


def test_structure_output_includes_primary_and_sources():
    frames = synthetic_sources()
    plan, _, _ = p7.build_plan(frames, minimum=1)
    rows = p7.structure(frames, plan)
    assert {r["dataset"] for r in rows} == {*p5.SOURCES, p7.TARGET}
    assert {r["class"] for r in rows if r["role"] == "primary_test"} == {"legitimate", "phishing"}
    assert all(0 <= r["https"] <= 1 for r in rows)
