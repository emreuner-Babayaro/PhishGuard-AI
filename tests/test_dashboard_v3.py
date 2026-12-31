import socket
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from phishguard.dashboard_data import (
    IntegrityError, NAMES, valid_url, analyze_url, comparison_frame, verify_file,
    digest, assert_external_metrics, REPRESENTATIONS,
)
from phishguard.phase3_features import feature_sets

@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    def refuse(*args,**kwargs):raise AssertionError("network attempted")
    monkeypatch.setattr(socket,"getaddrinfo",refuse)


def test_url_validation():
    _, host, domain=valid_url("https://www.example.com/a?x=1")
    assert host=="www.example.com" and domain=="example.com"
    assert valid_url("example.org/path")[1]=="example.org"
    for bad in ("", "javascript:alert(1)", "https://[bad", "https://example.com:99999",
                "https://example.com/a b","https://example.com\\path","file:///tmp/test",
                "https://example.com/\n"):
        with pytest.raises(ValueError): valid_url(bad)


def test_verify_artifact_refuses_change(tmp_path):
    p=tmp_path/"report.csv";p.write_text("reviewed")
    h=digest(p)
    assert verify_file(p,h)==p
    p.write_text("changed")
    with pytest.raises(IntegrityError): verify_file(p,h)


def test_score_all_models_synthetic():
    urls=["https://example.org/a", "https://unit.test", "x-1.example/a","other.test/a"]
    y=np.array([0,0,1,1])
    sets=feature_sets(urls)
    bundles={rep:{"columns":list(X),"model":RandomForestClassifier(n_estimators=3,random_state=42).fit(X,y)} for rep,X in sets.items()}
    a=analyze_url("https://example.org/sample",bundles)
    assert len(a["rows"])==4 and a["domain_group"]=="example.org"
    assert all(0<=r["score"]<=1 and r["flagged"]==(r["score"]>=.5) for r in a["rows"])
    assert set(a["features"])==set(NAMES)


def test_external_metrics_integrity():
    df=pd.DataFrame([{"representation":r,"subset":"cleaned","rows":10,"benign_rows":5,
                      "phishing_rows":5,"tn":3,"fp":2,"fn":1,"tp":4,"accuracy":.7,
                      "precision":4/6,"recall":.8,"f1":8/11,"fpr":.4,"roc_auc":.8}
                     for r in REPRESENTATIONS])
    assert_external_metrics(df,["cleaned"])
    df.loc[0,"fpr"]=.1
    with pytest.raises(IntegrityError,match="metric"): assert_external_metrics(df,["cleaned"])


def test_missing_project_reports_shows_clear_error(tmp_path,monkeypatch):
    from pathlib import Path
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("PHISHGUARD_RESEARCH_ROOT",str(tmp_path))
    app=AppTest.from_file(str(Path(__file__).parents[1]/"app/dashboard_v3.py"),default_timeout=30).run()
    assert not app.exception
    assert app.error and "Missing local artifact" in app.error[0].value
