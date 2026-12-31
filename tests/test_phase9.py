import csv
import io
import json
import re
from datetime import date
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from phishguard import phase9 as p9
from phishguard import phase9_download as dl


def raw(rows):
    return pd.DataFrame([("train" if i % 2 == 0 else "test", f"{i+1:064x}",
                          url, label, when) for i, (url, label, when) in enumerate(rows)],
                        columns=dl.HEADER)


def fixture_rows():
    return raw([
        ("https://fit-benign.com/a", "benign", "2024-10-01"),
        ("https://fit-phish.com/a", "phish", "2025-02-28"),
        ("https://other.fit-benign.com/b", "benign", "2025-03-01"),
        ("https://cal-benign.com/a", "benign", "2025-03-02"),
        ("https://cal-phish.com/a", "phish", "2025-04-30"),
        ("https://fit-phish.com/b", "phish", "2025-05-01"),
        ("https://cal-benign.com/new", "benign", "2025-05-01"),
        ("https://early-benign.com/a", "benign", "2025-05-02"),
        ("https://early-phish.com/a", "phish", "2025-08-31"),
        ("http://www.early-benign.com/a/", "benign", "2025-09-01"),
        ("https://early-benign.com/new", "benign", "2025-09-01"),
        ("https://late-phish.com/a", "phish", "2025-12-31"),
    ])


def test_chronological_split_and_domain_keys():
    good, report, monthly = p9.normalize_raw(fixture_rows())
    roles, records, _, overlap = p9.build_plan(good, minimum=1)
    assert all(x["eligible"] for x in records)
    assert [len(roles[r]) for r, _, _ in p9.WINDOWS] == [2, 2, 2, 2]
    assert records[1]["development_overlap_rows_removed"] == 1
    assert records[2]["development_overlap_rows_removed"] == 2
    assert records[3]["earlier_test_key_rows_removed_additional"] == 1
    assert set(roles["early_test"].domain) & set(roles["late_test"].domain) == {"early-benign.com"}
    assert report["invalid_date_rows"] == 0
    assert monthly.raw_rows.sum() == len(good)


def test_no_future_labels_change_fit():
    original = fixture_rows()
    future = raw([("https://fit-benign.com/a", "phish", "2025-10-01")])
    future.loc[0, "sha256"] = f"{999:064x}"
    a, _, _ = p9.normalize_raw(original)
    b, _, _ = p9.normalize_raw(pd.concat([original, future], ignore_index=True))
    pa_, *_ = p9.build_plan(a, minimum=1)
    pb_, *_ = p9.build_plan(b, minimum=1)
    assert p9.row_digest(pa_["fit"]) == p9.row_digest(pb_["fit"])
    assert list(pa_["fit"].y) == list(pb_["fit"].y)


def test_date_and_url_failures():
    data = raw([("https://valid.com/", "benign", "2025-02-30"),
                ("https://valid.com/", "phish", "2026-01-01"),
                ("file:///bad", "benign", "2025-01-01"),
                ("https://valid.com/", "phish", "2025-01-01")])
    good, report, _ = p9.normalize_raw(data)
    assert len(good) == 1
    assert report["invalid_date_rows"] == report["outside_documented_window_rows"] == report["invalid_url_rows"] == 1


def test_unknown_label_not_inferred():
    d = fixture_rows()
    d.loc[0, "label"] = "0"
    with pytest.raises(ValueError, match="Unrecognized"):
        p9.normalize_raw(d)


def test_conflicts_and_duplicates_by_loose_key():
    d = raw([("https://one.com/a", "benign", "2025-01-01"),
             ("http://www.one.com/a/", "phish", "2025-01-01"),
             ("https://two.com/a", "benign", "2025-01-02"),
             ("http://www.two.com/a/", "benign", "2025-01-01")])
    good, *_ = p9.normalize_raw(d)
    clean, conflicts, duplicates = p9.clean_window(good)
    assert (len(clean), conflicts, duplicates) == (1, 2, 1)
    assert clean.iloc[0].date == "2025-01-01"


def test_coverage_gate():
    d, *_ = p9.normalize_raw(fixture_rows())
    _, records, _, _ = p9.build_plan(d, minimum=100)
    assert not any(x["eligible"] for x in records)


def parquet_bytes():
    t = pa.table({"sha256": ["a"*64, "b"*64],
                  "url": ["https://first.com/a", "https://second.com/b"],
                  "label": ["benign", "phish"],
                  "date": pa.array([date(2025, 1, 2), date(2025, 9, 1)], type=pa.date32()),
                  "html": ["SYNTHETIC-HTML-" * 1000, "SYNTHETIC-HTML-" * 1000]})
    sink = io.BytesIO()
    pq.write_table(t, sink, compression="NONE")
    return sink.getvalue()


class FakeResponse:
    def __init__(self, data, lo, hi, status=206):
        self.status_code = status
        self.headers = {"Content-Range": f"bytes {lo}-{hi}/{len(data)}"}
        self.payload = data[lo:hi+1]
        self.iterated = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def iter_content(self, chunk_size):
        self.iterated = True
        yield self.payload


class FakeSession:
    def __init__(self, data, status=206):
        self.data = data
        self.status = status
        self.calls = []

    def get(self, url, headers, **kwargs):
        match = re.fullmatch(r"bytes=(\d+)-(\d+)", headers["Range"])
        lo, hi = map(int, match.groups())
        response = FakeResponse(self.data, lo, hi, self.status)
        self.calls.append(response)
        return response


def test_project_parquet_metadata_only(tmp_path):
    path = tmp_path/"result.csv"
    parquet = parquet_bytes()
    rec = dl.project_shard(io.BytesIO(parquet), "test", path)
    assert rec["rows"] == 2 and rec["labels"] == {"benign": 1, "phish": 1}
    assert rec["sha256"] == dl.digest(path)
    assert "SYNTHETIC-HTML" not in path.read_text()
    with path.open() as f:
        rows = list(csv.reader(f))
    assert rows[0] == list(dl.HEADER)
    assert rows[1][-1] == "2025-01-02"


def test_project_through_range_reader(tmp_path):
    data = parquet_bytes()
    session = FakeSession(data)
    budget = [0]
    with dl.RangeReader(session, "https://huggingface.co/synthetic", budget) as reader:
        rec = dl.project_shard(reader, "train", tmp_path/"metadata.csv")
    assert rec["rows"] == 2
    assert len(session.calls) > 1
    assert budget[0] > 0


def test_no_full_download_if_range_ignored():
    session = FakeSession(b"abcdefghi", status=200)
    with pytest.raises(ValueError, match="Range"):
        dl.RangeReader(session, "https://huggingface.co/synthetic", [0])
    assert not session.calls[0].iterated


def test_range_size_mismatch_rejected():
    session = FakeSession(b"abcdefghi")
    with pytest.raises(ValueError, match="size mismatch"):
        dl.RangeReader(session, "https://huggingface.co/synthetic", [0], size=8)


def test_verified_reference_if_available():
    reference = Path(__file__).parents[1]/"results_phase8"
    if not (reference/"manifest.json").exists():
        pytest.skip("Phase 8 outputs are not part of core synthetic test fixtures.")
    record = p9.verify_phase8(reference)
    assert record["manifest_sha256"] == p9.PHASE8_SHA
    assert "primary_result.json" in record["outputs_verified"]


def test_audit_writes_only_aggregate_output(tmp_path, monkeypatch):
    fixture = fixture_rows()
    monkeypatch.setattr(p9, "verify_phase8", lambda _: {"manifest_sha256": p9.PHASE8_SHA})
    monkeypatch.setattr(p9, "load_projection", lambda _: (fixture, {"revision":"a"*40,
                         "metadata_sha256":"b"*64}, "c"*64))
    out = tmp_path/"audit"
    p9.run_audit(tmp_path, out, tmp_path)
    audit = json.loads((out/"audit.json").read_text())
    assert not audit["eligible"]
    assert not audit["training_run"] and not audit["predictions_run"]
    for file in out.iterdir():
        content = file.read_text()
        assert "fit-benign.com" not in content and "https://fit" not in content
    assert len(audit["output_sha256"]) == 5
    assert set(audit["output_sha256"]) == {x.name for x in out.glob("*.csv")}
    with pytest.raises(FileExistsError):
        p9.run_audit(tmp_path, out, tmp_path)
