"""Only synthetic ZIP metadata and CSV header tests; no network or real URLs."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
import zipfile

from phishguard import phase12b_prep as p


def archive(root,files):
    path=Path(root)/"dummy.zip"
    with zipfile.ZipFile(path,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for n,data in files.items():z.writestr(n,data)
    return path


class Tests(unittest.TestCase):
    def test_pins(self):
        self.assertIn("pin_sha256",p.snapshot())

    def test_source_checksum(self):
        with TemporaryDirectory() as root:
            path=archive(root,{"table.csv":"URL,Label\nfoo,0\n"})
            b=path.read_bytes()
            r=p.hash_archive(path,hashlib.md5(b,usedforsecurity=False).hexdigest())
            self.assertEqual(r["archive_sha256"],hashlib.sha256(b).hexdigest())
            self.assertEqual(r["archive_bytes"],len(b))
            with self.assertRaises(ValueError):p.hash_archive(path)

    def test_inventory_recognizes_columns_without_raw_output(self):
        with TemporaryDirectory() as root:
            path=archive(root,{"PRIVATE_FILE_NAME.csv":"URL,Label,url_length\nhttps://sensitive.example/path,0\n",
                               "embedded-page.html":"private web content",
                               "pictures/screenshot.png":b"ignored"})
            r=p.archive_inventory(path)
            self.assertEqual(r["tabular_members"],1)
            row=r["table_inventory"][0]
            self.assertEqual(row["url_candidate_indices"],[0])
            self.assertEqual(row["label_candidate_indices"],[1])
            self.assertEqual(row["delimiter"],"comma")
            s=json.dumps(r)
            for private in ("PRIVATE_FILE_NAME","sensitive.example","private web content","screenshot"):
                self.assertNotIn(private,s)

    def test_unknown_header_never_prints_data(self):
        with TemporaryDirectory() as root:
            path=archive(root,{"data.csv":"https://private.example/url,0\nhttps://other.example,1\n"})
            r=p.archive_inventory(path)
            self.assertEqual(r["table_inventory"][0]["header_status"],"no_recognized_tabular_header")
            self.assertNotIn("private.example",json.dumps(r))

    def test_tsv_and_header_only(self):
        with TemporaryDirectory() as root:
            path=archive(root,{"nested/data.tsv":"url\tClass Label\tprivate_column_name\nvalue\t1\tprivate_value\n",
                               "data.xlsx":b"not read"})
            r=p.archive_inventory(path)
            a,b=r["table_inventory"]
            self.assertEqual(a["delimiter"],"tab")
            self.assertEqual(a["label_candidate_indices"],[1])
            self.assertEqual(a["column_count"],3)
            self.assertNotIn("private_column_name",json.dumps(r))
            self.assertEqual(b["header_status"],"format_requires_separate_review")

    def test_header_limit_and_member_limit(self):
        with TemporaryDirectory() as root:
            path=archive(root,{"a.csv":b"A"*(p.MAX_HEADER_BYTES+1),"b.csv":"url,label\n"})
            self.assertEqual(p.archive_inventory(path)["table_inventory"][0]["header_status"],"header_limit")
            with patch.object(p,"MAX_CSV_MEMBERS",1):
                r=p.archive_inventory(path)
                self.assertTrue(r["inventory_limit_exceeded"])
                self.assertEqual(r["table_inventory"],[])

    def test_inspection_writes_aggregate_only(self):
        with TemporaryDirectory() as root:
            path=archive(root,{"data.csv":"url,label\nhttps://private.example,0\n"})
            out=Path(root)/"report"
            identity=p.hash_archive(path,hashlib.md5(path.read_bytes(),usedforsecurity=False).hexdigest())
            with patch.object(p,"hash_archive",return_value=identity):
                p.inspect_archive(path,out,{"winner":p.WINNER},p.snapshot())
                with self.assertRaises(FileExistsError):p.inspect_archive(path,out,{},p.snapshot())
            self.assertEqual({x.name for x in out.iterdir()},{"inspection.json","manifest.json"})
            report=json.loads((out/"inspection.json").read_text())
            self.assertFalse(report["training_run"])
            self.assertFalse(report["predictions_run"])
            self.assertFalse(report["external_cohort_audited"])
            self.assertEqual(report["archive_sha256"],identity["archive_sha256"])
            self.assertNotIn("private.example",(out/"inspection.json").read_text())
            p.p11.check_inventory(out,p.p11.read_json(out/"manifest.json"),{"inspection.json"})


if __name__=="__main__":unittest.main()
