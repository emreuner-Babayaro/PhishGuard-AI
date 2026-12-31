"""Synthetic verification; no real PhreshPhish metadata or predictions."""
import json
import time

import numpy as np
import pandas as pd
import pytest

from phishguard import phase9_evaluate as ev


def fixture():
    def frame(prefix, date, start, shared=False):
        domain = [f"{prefix}-clean.example", f"{prefix}-phish.example",
                  "shared-clean.example" if shared else f"{prefix}-clean2.example",
                  "shared-phish.example" if shared else f"{prefix}-phish2.example"]
        y=[0,1,0,1]
        urls=[f"https://{d}/example" for d in domain]
        return pd.DataFrame(dict(url=urls,domain=domain,y=y,date=date,
                                 key=urls,loose_key=urls,sample=[str(s) for s in range(start,start+4)],
                                 row_id=np.arange(start,start+4)))
    return dict(fit=frame("fit","2024-08-01",0),
                calibration=frame("cal","2024-10-01",4),
                early_test=frame("early","2025-06-01",8,True),
                late_test=frame("late","2025-10-01",12,True))


def test_reviewed_hash_fails_before_data(tmp_path):
    (tmp_path/"audit.json").write_text("{}")
    with pytest.raises(ValueError,match="Reviewed Phase 9.1 audit hash differs"):
        ev.load_reviewed(tmp_path,tmp_path,tmp_path,tmp_path,time.perf_counter())


def test_freeze_before_either_test(tmp_path):
    roles=fixture()
    models,frozen,cal,ts=ev.fit_and_freeze(roles["fit"],roles["calibration"],tmp_path,time.perf_counter())
    assert frozen["models_frozen"] and not frozen["test_predictions_run"]
    assert len(models)==2 and len(ts)==len(cal)==4
    assert (cal.loc[cal.policy=="calibrated_cap","fpr"]<=.05).all()
    original=(tmp_path/"freeze_before_tests.json").read_bytes()
    table,scores=ev.evaluate_tests(roles,models,frozen,time.perf_counter())
    assert len(table)==8 and (table.rows==4).all()
    assert (tmp_path/"freeze_before_tests.json").read_bytes()==original
    counts=ev.joint_counts(roles,scores,frozen)
    assert counts.shape==(6,2,4,4)
    for i,period in enumerate(ev.PERIODS):
        for j,(r,p) in enumerate(ev.CONFIGS):
            row=table[(table.period==period)&(table.representation==r)&(table.policy==p)].iloc[0]
            assert tuple(counts[:,i,j].sum(axis=0))==tuple(row[k] for k in ("tn","fp","fn","tp"))
    boot=ev.bootstrap(counts)
    ci,contrast=ev.interval_tables(counts,boot)
    assert len(ci)==40 and len(contrast)==20
    summary=ev.primary_result(table,ci,contrast,counts,boot)
    json.dumps(summary,allow_nan=False)
    assert summary["union_domains"]==6
    assert len(ev.equal_domains(counts))==16
    ev.plot_intervals(ci,tmp_path/"comparison.png")
    assert (tmp_path/"comparison.png").stat().st_size>0


def test_shared_domains_use_same_bootstrap_weight():
    counts=np.zeros((4,2,len(ev.CONFIGS),4),dtype=int)
    # The two periods have the same per-domain counts so every paired
    # draw must give exactly zero temporal difference, even when resampled.
    counts[0,:,:,0]=2
    counts[1,:,:,1]=1
    counts[2,:,:,2]=3
    counts[3,:,:,3]=2
    draws=ev.bootstrap(counts,draws=100,seed=51)
    np.testing.assert_array_equal(draws[:,0],draws[:,1])
    _,c=ev.interval_tables(counts,draws)
    assert (c[["estimate","lower_95","upper_95"]]==0).all().all()
    assert 0<len(draws)<=100


def test_domain_equal_weight_different_from_row_weight():
    counts=np.zeros((3,2,len(ev.CONFIGS),4),dtype=int)
    counts[0,:,:,0]=9
    counts[1,:,:,1]=1
    counts[2,:,:,3]=1
    a=ev.equal_domains(counts)
    fpr=a[a.metric=="fpr"]
    assert np.allclose(fpr.url_weighted,.1)
    assert np.allclose(fpr.equal_domain,.5)


def test_development_overlap_blocked(tmp_path):
    roles=fixture()
    roles["calibration"].loc[0,"domain"]=roles["fit"].loc[0,"domain"]
    with pytest.raises(ValueError,match="Development windows not disjoint"):
        ev.fit_and_freeze(roles["fit"],roles["calibration"],tmp_path,time.perf_counter())


def test_no_overwrite(tmp_path):
    out=tmp_path/"already"
    out.mkdir()
    with pytest.raises(FileExistsError):
        ev.run(tmp_path,tmp_path,tmp_path,tmp_path,out)


def test_all_invalid_draws_stop():
    counts=np.zeros((2,2,len(ev.CONFIGS),4),dtype=int)
    counts[:,:,:,0]=1
    with pytest.raises(ValueError,match="No valid domain bootstrap"):
        ev.bootstrap(counts,draws=20)
