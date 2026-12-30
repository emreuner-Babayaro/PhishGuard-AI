"""Project only four metadata columns from the official pinned PhreshPhish release.

No embedded URL is requested, resolved, printed or visited. No HTML is selected.
Local staged shard files are private and resumable. Never publish metadata.csv.
"""
import csv
import hashlib
import io
import json
import re
import shutil
import time
from collections import Counter
from datetime import date
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import requests

REPO = "phreshphish/phreshphish"
TAG = "v1.0.1"
BASE = "https://huggingface.co"
EXPECTED = {"train": {"benign": 276729, "phish": 221526},
            "test": {"benign": 91260, "phish": 76800}}
COLUMNS = ("sha256", "url", "label", "date")
HEADER = ("split", *COLUMNS)
SHARD = re.compile(r"data/(train|test)-(\d+)\.parquet\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
MAX_READ = 16 * 1024**2
MAX_TRANSFER = 2 * 1024**3


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write_json(path, obj):
    path = Path(path)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def get_plan(session):
    url = f"{BASE}/api/datasets/{REPO}/revision/{TAG}"
    with session.get(url, params={"blobs": "true"}, timeout=(20, 90)) as res:
        res.raise_for_status()
        info = res.json()
    if info.get("id", info.get("repoId")) != REPO or not SHA.fullmatch(str(info.get("sha", ""))):
        raise ValueError("Official release identity was not established.")
    shards = []
    for item in info["siblings"]:
        name = item["rfilename"]
        match = SHARD.fullmatch(name)
        if match:
            shards.append({"path": name, "split": match[1],
                           "bytes": item.get("size"), "blob_id": item.get("blobId"),
                           "lfs_sha256": (item.get("lfs") or {}).get("sha256")})
        elif name.startswith("data/") and name.endswith(".parquet"):
            raise ValueError("Unexpected parquet shard naming; review release.")
    for split in EXPECTED:
        ids = sorted(int(SHARD.fullmatch(s["path"])[2]) for s in shards if s["split"] == split)
        if not ids or ids != list(range(len(ids))):
            raise ValueError("Missing or non-contiguous release shard inventory.")
    return {"repo": REPO, "tag": TAG, "revision": info["sha"],
            "shards": sorted(shards, key=lambda s: (s["split"], int(SHARD.fullmatch(s["path"])[2])))}


class RangeReader(io.RawIOBase):
    """Strict HTTP range reader: a server ignoring Range is rejected before reading a body."""

    def __init__(self, session, url, budget, size=None):
        self.session = session
        self.url = url
        self.budget = budget
        self.size = size
        self.pos = 0
        self._range(0, 1)
        if not self.size or self.size < 8:
            raise ValueError("Invalid parquet size.")

    def _range(self, start, length):
        if length <= 0:
            return b""
        if length > MAX_READ or self.budget[0] + length > MAX_TRANSFER:
            raise ValueError("Projected download safety limit reached; no full-file fallback.")
        end = start + length - 1
        for attempt in range(4):
            try:
                with self.session.get(self.url, headers={"Range": f"bytes={start}-{end}",
                                                        "Accept-Encoding": "identity"},
                                      stream=True, timeout=(20, 120)) as res:
                    if res.status_code in (429, 500, 502, 503, 504):
                        res.raise_for_status()
                    if res.status_code != 206:
                        raise ValueError("Provider did not honor HTTP Range. No full download attempted.")
                    match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", res.headers.get("Content-Range", ""))
                    if (not match or tuple(map(int, match.groups()[:2])) != (start, end)
                            or (self.size is not None and int(match[3]) != self.size)
                            or res.headers.get("Content-Encoding", "identity").lower() != "identity"):
                        raise ValueError("Provider range/size mismatch.")
                    self.size = int(match[3])
                    if end >= self.size:
                        raise ValueError("Range extends past shard.")
                    data = bytearray()
                    for chunk in res.iter_content(chunk_size=64 * 1024):
                        self.budget[0] += len(chunk)
                        if len(data) + len(chunk) > length or self.budget[0] > MAX_TRANSFER:
                            raise ValueError("Unexpected range response length or transfer limit.")
                        data.extend(chunk)
                    if len(data) != length:
                        raise IOError("Incomplete projected range.")
                    return bytes(data)
            except (requests.RequestException, IOError):
                if attempt == 3:
                    raise
                time.sleep(2 ** attempt)
        raise RuntimeError("Unreachable")

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        target = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset if whence == io.SEEK_END else -1
        if target < 0:
            raise ValueError("Invalid seek.")
        self.pos = target
        return target

    def read(self, count=-1):
        if self.closed:
            raise ValueError("Reader is closed.")
        left = max(0, self.size - self.pos)
        count = left if count is None or count < 0 else min(count, left)
        if count > MAX_READ:
            raise ValueError("Unexpected large read; no whole-shard fallback.")
        data = self._range(self.pos, count)
        self.pos += len(data)
        return data

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


def project_shard(file, split, destination):
    """Works with a local file or strict range reader. Writes only fixed metadata."""
    p = pq.ParquetFile(file, pre_buffer=False, buffer_size=0)
    schema = p.schema_arrow
    if not set(COLUMNS) <= set(schema.names):
        raise ValueError("Required official metadata columns absent.")
    if not pa.types.is_date32(schema.field("date").type) and not pa.types.is_date64(schema.field("date").type):
        raise ValueError("Expected collection date, not an inferred timestamp.")
    counts = Counter()
    rows = 0
    with Path(destination).open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(HEADER)
        for batch in p.iter_batches(batch_size=4096, columns=list(COLUMNS), use_threads=False):
            if set(batch.schema.names) != set(COLUMNS):
                raise ValueError("Column projection failed.")
            values = [batch.column(batch.schema.get_field_index(c)).to_pylist() for c in COLUMNS]
            for sample, url, label, when in zip(*values):
                if label not in EXPECTED[split]:
                    raise ValueError("Unknown or missing source label.")
                if not isinstance(sample, str) or not re.fullmatch(r"[0-9a-f]{64}", sample):
                    raise ValueError("Invalid source sample ID.")
                if when is not None and not isinstance(when, date):
                    raise ValueError("Invalid source collection date.")
                if url is not None and not isinstance(url, str):
                    raise ValueError("Non-text URL field.")
                writer.writerow([split, sample, url or "", label, when.isoformat() if when else ""])
                counts[label] += 1
                rows += 1
    if rows != p.metadata.num_rows:
        raise ValueError("Projection row count mismatch.")
    return {"rows": rows, "labels": dict(counts), "sha256": digest(destination)}


def acquire(out="data/phreshphish"):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    final, manifest = out/"metadata.csv", out/"download_manifest.json"
    if final.exists() or manifest.exists():
        if final.exists() and manifest.exists() and digest(final) == json.loads(manifest.read_text(encoding="utf-8"))["metadata_sha256"]:
            print("Existing complete metadata projection verified. Nothing overwritten.", flush=True)
            return
        raise ValueError("Incomplete or altered final projection. Preserve it and choose another --data-dir.")
    stage = out/".phase9_partial"
    stage.mkdir(exist_ok=True)
    plan_path = stage/"plan.json"
    budget = [0]
    with requests.Session() as session:
        session.headers["User-Agent"] = "PhishGuard-AI-academic-offline-metadata/9.0"
        if plan_path.exists():
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
        else:
            plan = get_plan(session)
            write_json(plan_path, plan)
        # Resume only a well-formed pinned plan from the same official release.
        if plan.get("repo") != REPO or plan.get("tag") != TAG or not SHA.fullmatch(plan.get("revision", "")):
            raise ValueError("Invalid saved projection plan.")
        if not plan["shards"]:
            raise ValueError("Empty shard plan.")
        print(f"Official release {TAG}, pinned revision {plan['revision']}; {len(plan['shards'])} shards.", flush=True)
        records = []
        for i, shard in enumerate(plan["shards"], 1):
            name, split = shard["path"], shard["split"]
            match = SHARD.fullmatch(name)
            if not match or match[1] != split:
                raise ValueError("Invalid staged shard path.")
            part = stage/(Path(name).stem + ".csv")
            receipt = part.with_suffix(".json")
            if part.exists() and receipt.exists():
                rec = json.loads(receipt.read_text(encoding="utf-8"))
                if rec["path"] != name or rec["projection_sha256"] != digest(part):
                    raise ValueError("Staged shard hash mismatch.")
                print(f"[{i}/{len(plan['shards'])}] {Path(name).name}: verified cached projection", flush=True)
            else:
                temp = part.with_suffix(".tmp")
                url = f"{BASE}/datasets/{REPO}/resolve/{plan['revision']}/{name}"
                print(f"[{i}/{len(plan['shards'])}] {Path(name).name}: reading metadata columns", flush=True)
                with RangeReader(session, url, budget, shard["bytes"]) as reader:
                    rec = project_shard(reader, split, temp)
                    rec["remote_bytes"] = reader.size
                rec.update({"path": name, "split": split, "projection_sha256": rec.pop("sha256")})
                temp.replace(part)
                write_json(receipt, rec)
            records.append(rec)
    totals = {s: Counter() for s in EXPECTED}
    for rec in records:
        totals[rec["split"]].update(rec["labels"])
    if {s: dict(c) for s, c in totals.items()} != EXPECTED:
        raise ValueError("Projected class totals differ from official v1.0.1 counts. No finalization.")
    # Combine bytes, retaining one header; CSV fields may contain quoted newlines.
    temp = out/"metadata.csv.tmp"
    with temp.open("wb") as dst:
        dst.write((",".join(HEADER) + "\n").encode())
        for item in plan["shards"]:
            with (stage/(Path(item["path"]).stem+".csv")).open("rb") as src:
                if src.readline() != (",".join(HEADER)+"\n").encode():
                    raise ValueError("Staged projection schema differs.")
                shutil.copyfileobj(src, dst)
    result = {**plan, "columns": list(COLUMNS), "labels": EXPECTED,
              "rows": sum(sum(c.values()) for c in EXPECTED.values()),
              "projection_records": records, "metadata_sha256": digest(temp),
              "metadata_bytes": temp.stat().st_size, "network_transfer_this_run_bytes": budget[0],
              "pyarrow_version": pa.__version__, "requests_version": requests.__version__,
              "embedded_urls_visited": False, "html_selected": False,
              "training_run": False, "predictions_run": False}
    temp.replace(final)
    write_json(manifest, result)
    # Only our own private staged files are removed after successful completion.
    shutil.rmtree(stage)
    print(f"Acquisition finished: {result['rows']:,} rows, {result['metadata_bytes']:,} metadata bytes.", flush=True)
    print("No model training or predictions. Keep metadata.csv private.", flush=True)
