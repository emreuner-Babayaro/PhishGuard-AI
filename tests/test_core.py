import socket
from pathlib import Path
import numpy as np, pandas as pd, pytest
from phishguard.data import validate
from phishguard.experiment import check_folds, run, score, splits
from phishguard.data import canonical
from phishguard.features import domain_group, featurize, parse

@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*a, **k): raise AssertionError("network access attempted")
    real = socket.socket.connect
    def local_only(sock, address):
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1"):
            refuse()
        return real(sock, address)
    monkeypatch.setattr(socket.socket, "connect", local_only)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)

def test_features_offline_and_robust():
    X = featurize(["http://192.0.2.1:8080/a?x=1", "http://[bad", "example.com"])
    assert X.is_ip[0] == 1 and X.has_port[0] == 1 and not X.isna().any().any()

def test_domain_grouping():
    assert domain_group("https://a.example.co.uk/x") == domain_group("http://b.example.co.uk")
    assert domain_group("http://a.github.io") != domain_group("http://b.github.io")

def test_url_edge_cases():
    assert parse("example.com/?next=http://a.test")[2] == "example.com"
    assert parse("//example.com/a")[2] == "example.com"
    assert canonical("http://a.com/x/") != canonical("http://a.com/x")
    assert canonical("HTTP://A.com/") == canonical("http://a.com")
    assert canonical("http://a.com/X") != canonical("http://a.com/x")
    assert domain_group("http://bücher.de") == domain_group("http://xn--bcher-kva.de")
    assert domain_group("http://[2001:db8:0::1]/") == domain_group("http://[2001:db8::1]/")
    for bad in ["http://", "http://[bad", "http://a.com:99999", "http://a..com", "://", "%%%"]:
        assert not featurize([bad]).isna().any().any() and domain_group(bad)

def test_fold_checks_reject_bad_folds():
    y, groups, keys = np.array([0, 1, 0, 1]), np.array(["a", "b", "a", "c"]), np.arange(4)
    with pytest.raises(ValueError, match="lacks a class"):
        check_folds({"random": [(np.array([0, 1]), np.array([2]))]}, y, groups, keys)
    with pytest.raises(ValueError, match="domains in train and test"):
        check_folds({"domain_grouped": [(np.array([0, 1]), np.array([2, 3]))]}, y, groups, keys)

def test_validation_labels_and_duplicates():
    df = pd.DataFrame({"URL": ["http://a.com", "http://A.com/", "http://b.com", "http://c.com", "http://c.com"],
                       "label": [0, 0, 1, 0, 1]})
    clean, rep = validate(df)
    assert rep["duplicate_rows_removed"] == 1 and rep["conflicting_label_rows"] == 2
    assert list(clean.y) == [1, 0]
    with pytest.raises(ValueError):
        validate(df.assign(label=2))

def test_grouped_split_has_no_overlap():
    groups = np.repeat(np.arange(40), 3)
    for tr, te in splits(np.repeat(np.arange(40) % 2, 3), groups)["domain_grouped"]:
        assert not set(groups[tr]) & set(groups[te])

def test_false_positive_rate():
    assert score(np.array([0, 0, 1, 1]), np.array([.9, .1, .8, .7]))["fpr"] == 0.5

def test_pipeline_end_to_end(tmp_path, monkeypatch):
    """Synthetic fixture: checks plumbing only, never a research result."""
    df = pd.DataFrame({"URL": [f"https://site{i}.example/" if i % 2 else f"http://x{i}-login.test/a/{i}"
                               for i in range(100)], "label": [i % 2 for i in range(100)]})
    df.to_csv(tmp_path / "d.csv", index=False)
    run(tmp_path / "d.csv", tmp_path / "out")
    assert (tmp_path / "out" / "model.joblib").exists()
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("PHISHGUARD_RESULTS", str(tmp_path / "out"))
    app = AppTest.from_file(str(Path(__file__).parents[1] / "app" / "dashboard.py"), default_timeout=60).run()
    for url in ["http://x1-login.test/a", "http://[bad"]:
        app.text_input[0].input(url).run()
        assert not app.exception
    assert app.warning  # non-official data must be flagged
