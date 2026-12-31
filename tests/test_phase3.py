import socket
import time
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from phishguard.data import canonical
from phishguard.phase3 import grouped_folds, evaluate, run
from phishguard.phase3_features import feature_sets, normalized_full, lexical_host


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("network attempted")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_normalized_full_scheme_www_invariant():
    urls = ["https://www.example.com/a?x=1", "http://example.com/a?x=1",
            "example.com/a?x=1"]
    assert all(normalized_full(urls[0]) == normalized_full(u) for u in urls)
    assert normalized_full("https://example.com/") == normalized_full("example.com")
    assert normalized_full("example.com/a") != normalized_full("example.com/bb")


def test_host_features_idna_and_path_invariant():
    assert lexical_host("www.bücher.de") == lexical_host("xn--bcher-kva.de")
    X = feature_sets(["https://www.example.com/a", "example.com/other?x=123"])
    assert X["host_lexical"].iloc[0].equals(X["host_lexical"].iloc[1])
    assert not X["full_original"].iloc[0].equals(X["full_original"].iloc[1])


def test_features_finite_for_edge_cases():
    X = feature_sets(["http://[bad", "http://", "http://a.com:99999",
                      "http://192.0.2.1:30/a", "example.com/?next=http://a.test"])
    assert all(np.isfinite(frame.to_numpy()).all() for frame in X.values())


def test_grouped_folds_real_holdouts():
    groups = np.repeat(np.arange(40), 2)
    y = groups % 2
    keys = np.arange(len(y))
    _, a = grouped_folds(y, groups, keys)
    assert a.shared_domains.eq(0).all() and a.shared_keys.eq(0).all()
    assert a.test_rows.sum() == len(y)


def test_exploratory_pipeline_synthetic(tmp_path):
    def fixture(prefix):
        urls = [f"https://www.{prefix}{i}.example/" if i % 2 == 0 else
                f"{prefix}{i}-x.test/a/{i}" for i in range(100)]
        return pd.DataFrame({"url": urls, "key": [canonical(u) for u in urls],
                             "y": [i % 2 for i in range(100)]})
    train, ext = fixture("train"), fixture("external")
    report, hashes, cols = evaluate(
        train, ext, tmp_path, time.perf_counter(),
        make_model=lambda: RandomForestClassifier(n_estimators=3, random_state=42))
    assert report["domain_disjoint_rows"] == len(ext)
    assert len(hashes) == len(cols) == 4
    assert len(pd.read_csv(tmp_path / "fold_metrics.csv")) == 20
    assert len(pd.read_csv(tmp_path / "external_metrics.csv")) == 8
    assert (tmp_path / "external_comparison.png").exists()


def test_cli_refuses_overwrite(tmp_path):
    path = tmp_path / "existing"
    path.mkdir()
    with pytest.raises(FileExistsError):
        run("not-read", "not-read", out=path)
