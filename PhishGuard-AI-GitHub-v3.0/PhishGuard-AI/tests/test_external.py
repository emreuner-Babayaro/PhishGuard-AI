"""Synthetic fixtures: they check the code only and are never research results."""
import json, socket
import joblib, pandas as pd, pytest, sklearn
from sklearn.ensemble import RandomForestClassifier
from phishguard.external import load_urls, prepare, run, sha256
from phishguard.features import featurize

@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*a, **k): raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)

def write(path, text):
    path.write_text(text, encoding="utf-8"); return path

def test_loader(tmp_path):
    assert load_urls(write(tmp_path / "a", 'url\n"http://a.com/x,y"\n\n')) == ["http://a.com/x,y"]
    with pytest.raises(ValueError):
        load_urls(write(tmp_path / "b", "1,0,3,0.5\n2,1,4,0.1\n"))

def test_conflicts_and_duplicates(tmp_path):
    d, r = prepare(write(tmp_path / "b", "http://a.com/1\nhttp://a.com/1\nhttp://c.com/x\n"),
                   write(tmp_path / "p", "http://c.com/x\nhttp://d.com/y\n"))
    assert len(d) == 2 and r["conflicting_label_rows"] == 2 and r["duplicates_removed"] == 1

def test_frozen_run(tmp_path):
    urls = ["http://bad.test/login", "https://good.example/"] * 10
    train = tmp_path / "t.csv"
    pd.DataFrame({"URL": urls, "label": [0, 1] * 10}).to_csv(train, index=False)
    b = write(tmp_path / "b", "http://good.example/page\nhttp://new.org/a\n")
    p = write(tmp_path / "p", "http://other.net/login\n")
    res = tmp_path / "results"; res.mkdir()
    X = featurize(urls[:2])
    model = RandomForestClassifier(n_estimators=5, random_state=42).fit(X, [1, 0])
    joblib.dump({"model": model, "name": "random_forest", "columns": list(X)}, res / "model.joblib")
    write(res / "manifest.json", json.dumps({"protocol_version": "1.1", "official_row_count": True,
          "data_sha256": sha256(train), "sklearn": sklearn.__version__, "threshold": 0.5}))
    before = {f.name: sha256(f) for f in res.iterdir()}
    out = tmp_path / "ext"
    run(b, p, train, res, out)
    m = pd.read_csv(out / "metrics.csv").set_index("subset")
    assert m.rows["cleaned"] == 3 and m.rows["domain_disjoint"] == 2
    assert {f.name: sha256(f) for f in res.iterdir()} == before
    with pytest.raises(FileExistsError):
        run(b, p, train, res, out)
    joblib.dump({"model": model, "name": "gradient_boosting", "columns": list(X)}, res / "model.joblib")
    with pytest.raises(ValueError, match="not random_forest"):
        run(b, p, train, res, tmp_path / "ext2")
