import socket
import numpy as np
import pandas as pd
import pytest

from phishguard.data import canonical
from phishguard.phase3b import clean_urlphish, make_cohorts, run

@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network lookup attempted")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_correct_labels_and_disposition(tmp_path):
    p = tmp_path / "d.csv"
    pd.DataFrame({"URL": ["https://example.com", "HTTPS://EXAMPLE.COM/",
                          "x.test/a", "x.test/a", "y.test/b", "z.test/c", ""],
                  "label": [0, 0, 1, 0, 1, 0, 1]}).to_csv(p, index=False)
    d, r = clean_urlphish(p, expected_counts={0: 4, 1: 3})
    assert r["duplicate_rows_removed"] == 1
    assert r["conflicting_label_rows"] == 2
    assert r["invalid_url_rows_by_class"] == {"0": 0, "1": 1}
    assert len(d) == 3 and set(d.y) == {0, 1}


def test_rejects_wrong_dataset_count(tmp_path):
    p = tmp_path / "d.csv"
    pd.DataFrame({"url": ["a.test", "b.test"], "label": [0, 1]}).to_csv(p, index=False)
    with pytest.raises(ValueError, match="documented version 2"):
        clean_urlphish(p)


def test_rejects_unlabeled_or_feature_only(tmp_path):
    p = tmp_path / "d.csv"
    pd.DataFrame({"url": ["a.test", "b.test"], "label": [0, 7]}).to_csv(p, index=False)
    with pytest.raises(ValueError, match="Unknown"):
        clean_urlphish(p, expected_counts=None)
    pd.DataFrame({"url_length": [4, 3], "Label": [0, 1]}).to_csv(p, index=False)
    with pytest.raises(ValueError, match="raw URL"):
        clean_urlphish(p, expected_counts=None)


def fixture(urls, y):
    return pd.DataFrame({"url": urls, "key": list(map(canonical, urls)), "y": y})


def test_excludes_domains_from_both_previous_corpora():
    a = fixture(["https://a.example.com/x", "https://a.test/", "safe.net/a", "risk.net/x"], [0, 1, 0, 1])
    tr = fixture(["http://example.com/z"], [0])
    prior = fixture(["http://a.test"], [1])
    masks, records, overlaps = make_cohorts(a, tr, prior)
    assert masks["train_disjoint"].tolist() == [False, True, True, True]
    assert masks["both_disjoint"].tolist() == [False, False, True, True]
    assert overlaps["union"]["domain"] == 2
    assert not records[-1]["eligible"]


def test_evaluate_requires_audit(tmp_path):
    with pytest.raises(ValueError, match="Run audit first"):
        run("evaluate", "a", "b", "c", audit_dir=tmp_path / "audit", out=tmp_path / "out")


def test_refuses_overwrite(tmp_path):
    with pytest.raises(FileExistsError):
        run("audit", "a", "b", "c", audit_dir=tmp_path)


def test_frozen_prediction_synthetic(tmp_path, monkeypatch):
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from phishguard import phase3b
    from phishguard.phase3_features import feature_sets
    from phishguard.phase3 import sha256
    d = fixture([f"site{i}.example/a" if i % 2 else f"https://test{i}.net/"
                 for i in range(20)], [i % 2 for i in range(20)])
    X = feature_sets(d.url)
    (tmp_path / "models").mkdir()
    frozen = {"feature_columns": {}}
    hashes = {}
    for name, frame in X.items():
        model = RandomForestClassifier(n_estimators=3, random_state=42).fit(frame, d.y)
        frozen["feature_columns"][name] = list(frame)
        path = tmp_path / "models" / f"{name}.joblib"
        joblib.dump({"representation": name, "threshold": .5, "columns": list(frame), "model": model}, path)
        hashes[name] = sha256(path)
    monkeypatch.setattr(phase3b, "EXPECTED_MODELS", hashes)
    masks = {k: np.ones(len(d), dtype=bool) for k in ("cleaned","train_disjoint","both_disjoint")}
    records = [{"subset": k, "rows": len(d)} for k in masks]
    out = phase3b.predict_frozen(frozen, d, masks, records, tmp_path)
    assert len(out) == 12 and out.roc_auc.notna().all()
    assert ((out.tn + out.fp + out.fn + out.tp) == len(d)).all()
