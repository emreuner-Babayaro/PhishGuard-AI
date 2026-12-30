"""Synthetic checks only; never use real URL metadata."""
import json
import time
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from phishguard import phase10 as p10
from phishguard import phase5 as p5


def fixture():
    def frame(prefix, date, start):
        domain = [f"{prefix}-{i}.example" for i in range(8)]
        urls = [f"https://{d}/example" for d in domain]
        return pd.DataFrame(dict(url=urls,domain=domain,y=[0,1]*4,date=date,
                                 key=urls,loose_key=urls,sample=[str(s) for s in range(start,start+8)],
                                 row_id=np.arange(start,start+8)))
    return dict(fit=frame("fit","2024-08-01",0),calibration=frame("cal","2024-10-01",8),
                early_test=frame("early","2025-06-01",16),late_test=frame("late","2025-10-01",24))


def test_fixed_seed_inventory():
    assert p10.SEEDS == (42,7,19,73,101,137,211,307,401,509)
    assert len(set(p10.SEEDS)) == 10


def test_votes():
    r = p10.vote_summary([0,0,0,1,1,1],[0,10,1,0,10,9],10)
    assert len(r)==2
    for row in r:
        assert row["unanimously_flagged"]==row["unanimously_not_flagged"]==row["mixed_decision_rows"]==1
        assert row["mixed_decision_share"]==pytest.approx(1/3)


@pytest.mark.parametrize("votes", [[-1,1],[11,0],[.5,1]])
def test_invalid_votes(votes):
    with pytest.raises(ValueError,match="Invalid vote counts"):
        p10.vote_summary([0,1],votes,10)


def test_reference_output_tamper(tmp_path):
    hashes = {}
    for f in p10.EXPECTED_OUTPUTS:
        (tmp_path/f).write_text("fixture")
        hashes[f]=p5.digest(tmp_path/f)
    m={"outputs_sha256":hashes}
    p10.check_outputs(tmp_path,m)
    (tmp_path/"comparison.png").write_text("modified")
    with pytest.raises(ValueError,match="output changed"):
        p10.check_outputs(tmp_path,m)


def test_reference_manifest_tamper(tmp_path):
    (tmp_path/"manifest.json").write_text("{}")
    with pytest.raises(ValueError,match="Expected original"):
        p10.verify_reference(tmp_path)


def test_overlap_blocks_before_fit(tmp_path):
    roles=fixture()
    roles["calibration"].loc[0,"domain"]=roles["fit"].loc[0,"domain"]
    with pytest.raises(ValueError,match="Development overlap"):
        p10.fit_and_freeze(roles["fit"],roles["calibration"],tmp_path,time.perf_counter())


def test_fit_freeze_replay_and_evaluate(tmp_path):
    roles=fixture()
    started=time.perf_counter()
    models,frozen,cal=p10.fit_and_freeze(roles["fit"],roles["calibration"],tmp_path,started)
    assert frozen["all_models_frozen"] and not frozen["test_predictions_run"]
    assert len(models)==10 and len(cal)==20
    assert (cal[cal.policy=="calibrated_cap"].fpr<=.05).all()
    raw=(tmp_path/"freeze_before_tests.json").read_bytes()
    assert p10.check_replay(cal,cal[cal.seed==42].drop(columns="seed"))
    table,votes=p10.evaluate(roles,models,frozen,started)
    assert len(table)==40 and len(votes)==8
    assert (votes.unanimously_flagged+votes.unanimously_not_flagged+votes.mixed_decision_rows==votes.rows).all()
    assert (tmp_path/"freeze_before_tests.json").read_bytes()==raw
    assert p10.check_replay(table,table[table.seed==42].drop(columns="seed"),period=True)
    bad=table[table.seed==42].drop(columns="seed").copy()
    bad.loc[bad.index[0],"fp"]+=1
    with pytest.raises(ValueError,match="replay count"):
        p10.check_replay(table,bad,period=True)
    stats,paired,caps=p10.seed_summary(table)
    assert len(stats)==28 and len(paired)==14 and len(caps)==4
    assert stats.seeds.eq(10).all() and stats.sample_sd.ge(0).all()
    assert caps.seeds_meeting_cap.between(0,10).all()
    with pytest.raises(ValueError,match="Incomplete predetermined"):
        p10.seed_summary(table.iloc[:-1])
    with pytest.raises(ValueError,match="Complete predetermined"):
        p10.evaluate(roles,{42:models[42]},frozen,started)
    p10.plot(table,tmp_path/"comparison.png")
    assert (tmp_path/"comparison.png").stat().st_size>0


def test_descriptive_sd_is_sample():
    s=p10.descriptive([1,2,3])
    assert s==dict(seeds=3,mean=2.0,sample_sd=1.0,minimum=1.0,median=2.0,maximum=3.0)


def test_synthetic_run_output_and_no_overwrite(tmp_path, monkeypatch):
    roles = fixture()
    old = tmp_path/"prior"
    old.mkdir()
    models,frozen,cal,thresholds = p10.prev.fit_and_freeze(roles["fit"],roles["calibration"],old,time.perf_counter())
    metrics,_ = p10.prev.evaluate_tests(roles,models,frozen,time.perf_counter())
    audit = {"cohorts":[], "release":{}, "versions":{}}
    monkeypatch.setattr(p10,"verify_reference",lambda _: (audit,frozen,cal,metrics))
    monkeypatch.setattr(p10.prev,"load_reviewed",lambda *_: (roles,audit))
    out=tmp_path/"result"
    args=SimpleNamespace(reference=old,command="evaluate",out=out,data_dir=old,
                         audit_dir=old,original_dir=old,phase8_dir=old)
    p10.run(args)
    manifest=json.loads((out/"manifest.json").read_text())
    primary=json.loads((out/"primary_result.json").read_text())
    assert manifest["fits_completed"]==10 and manifest["test_evaluations"]==40
    assert primary["seed_42_replay_verified"]
    assert len(manifest["outputs_sha256"])==9
    for name, digest in manifest["outputs_sha256"].items():
        assert p5.digest(out/name)==digest
        if name.endswith((".csv",".json")):
            assert ".example" not in (out/name).read_text()
    with pytest.raises(FileExistsError):
        p10.run(args)
