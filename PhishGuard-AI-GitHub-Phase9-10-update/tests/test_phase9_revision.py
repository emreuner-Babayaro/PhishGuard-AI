"""Synthetic tests for preserving the failed audit and revised chronology."""
import pandas as pd
import pytest

from phishguard import phase9 as p9
from phishguard import phase9_revision as rev
from phishguard.phase9_download import HEADER


def fixture_rows():
    data = [
        ("https://fit-benign.example/a", "benign", "2024-07-01"),
        ("https://fit-phish.example/b", "phish", "2024-09-30"),
        ("https://fit-benign.example/b", "benign", "2024-10-01"),
        ("https://cal-benign.example/a", "benign", "2024-10-01"),
        ("https://cal-phish.example/a", "phish", "2024-10-31"),
        ("https://gap-one.example/a", "phish", "2024-11-01"),
        ("https://gap-two.example/a", "phish", "2025-03-02"),
        ("https://gap-three.example/a", "phish", "2025-04-30"),
        ("https://gap-one.example/b", "benign", "2025-05-01"),
        ("https://gap-two.example/b", "phish", "2025-06-01"),
        ("https://early-benign.example/a", "benign", "2025-06-01"),
        ("https://early-phish.example/a", "phish", "2025-08-31"),
        ("https://early-benign.example/a", "benign", "2025-09-01"),
        ("https://early-benign.example/b", "benign", "2025-09-01"),
        ("https://late-phish.example/a", "phish", "2025-12-31"),
    ]
    return pd.DataFrame([("train" if i < 12 else "test", f"{i+1:064x}",
                         url, label, day) for i, (url, label, day) in enumerate(data)], columns=HEADER)


def test_preserved_original_test_membership():
    good, *_ = p9.normalize_raw(fixture_rows())
    old, old_records, *_ = p9.build_plan(good, minimum=1)
    roles, records, _, _, replayed, _, _, gap = rev.build_revision(good, minimum=1)
    assert old_records == replayed
    assert not old_records[1]["eligible"] and old_records[1]["benign_rows"] == 0
    assert all(r["eligible"] for r in records)
    assert [len(roles[r]) for r, _, _ in rev.WINDOWS] == [2, 2, 2, 2]
    for role in ("early_test", "late_test"):
        pd.testing.assert_frame_equal(roles[role], old[role])
        assert p9.row_digest(roles[role]) == p9.row_digest(old[role])
    assert len(gap) == 3
    for frame in roles.values():
        assert not (set(gap.row_id) & set(frame.row_id))


def test_calibration_excludes_all_fit_domains():
    good, *_ = p9.normalize_raw(fixture_rows())
    roles, records, _, overlaps, *_ = rev.build_revision(good, minimum=1)
    assert records[1]["development_overlap_rows_removed"] == 1
    assert overlaps[1]["domain_overlap_rows"] == 1
    assert set(roles["calibration"].y) == {0, 1}
    assert not (set(roles["fit"].domain) & set(roles["calibration"].domain))


def test_gap_remains_in_test_exclusion_reference():
    good, *_ = p9.normalize_raw(fixture_rows())
    roles, records, _, _, _, _, _, gap = rev.build_revision(good, minimum=1)
    for role in ("early_test", "late_test"):
        for key in p9.KEYS:
            assert not (set(roles[role][key]) & set(gap[key]))
    assert records[2]["development_overlap_rows_removed"] == 2
    assert records[3]["earlier_test_key_rows_removed_additional"] == 1


def test_future_label_changes_cannot_alter_development():
    raw = fixture_rows()
    a, *_ = p9.normalize_raw(raw)
    raw.loc[raw.date >= "2024-11-01", "label"] = "benign"
    b, *_ = p9.normalize_raw(raw)
    pa, *_ = rev.build_revision(a, minimum=1)
    pb, *_ = rev.build_revision(b, minimum=1)
    for role in ("fit", "calibration"):
        pd.testing.assert_frame_equal(pa[role], pb[role])


def test_coverage_failure_still_stops():
    raw = fixture_rows()
    raw.loc[raw.date.str.startswith("2024-10"), "label"] = "phish"
    good, *_ = p9.normalize_raw(raw)
    _, records, *_ = rev.build_revision(good, minimum=1)
    assert not records[1]["eligible"]
    assert records[1]["benign_rows"] == 0


def test_original_hash_gate(tmp_path):
    (tmp_path / "audit.json").write_text("{}")
    with pytest.raises(ValueError, match="Original Phase 9.0 audit hash differs"):
        rev.verify_original(tmp_path)


def test_output_not_overwritten(tmp_path):
    out = tmp_path / "existing"
    out.mkdir()
    with pytest.raises(FileExistsError):
        rev.run_audit(tmp_path, out, tmp_path, tmp_path)


def test_revision_audit_replays_and_reports_only_aggregates(tmp_path, monkeypatch):
    import json
    raw = fixture_rows()
    # The synthetic originals deliberately lack sufficient real-protocol coverage.
    projection = {"revision": rev.REVISION, "metadata_sha256": "a"*64}
    monkeypatch.setattr(p9, "verify_phase8", lambda _: {"synthetic_reference": True})
    monkeypatch.setattr(p9, "load_projection", lambda _: (raw, projection, "b"*64))
    old = tmp_path / "old"
    p9.run_audit(tmp_path, old, tmp_path)
    old_audit = json.loads((old / "audit.json").read_text())
    monkeypatch.setattr(rev, "verify_original", lambda _: old_audit)
    monkeypatch.setattr(rev, "OCTOBER_COUNTS", {0: 2, 1: 1})
    monkeypatch.setattr(rev, "EXPECTED_TESTS", {
        r["role"]: (r["ordered_row_index_sha256"], r["rows"])
        for r in old_audit["cohorts"] if r["role"].endswith("_test")
    })
    out = tmp_path / "new"
    rev.run_audit(tmp_path, out, tmp_path, old)
    newer = json.loads((out / "audit.json").read_text())
    assert newer["original_audit_reproduced"] and newer["test_cohorts_unchanged"]
    assert not newer["training_run"] and not newer["predictions_run"] and not newer["eligible"]
    assert len(newer["output_sha256"]) == 6
    for f in out.iterdir():
        assert "https://" not in f.read_text()
        assert "fit-benign.example" not in f.read_text()
    assert json.loads((old / "audit.json").read_text()) == old_audit
