"""Synthetic offline checks. No real URL or target inference."""
import unittest
import io
from zipfile import ZipFile
import pandas as pd
from phishguard import phase12b_audit as a

def workbook(label="phishing", extra=""):
    ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    def cell(col,r,val):return f'<c r="{col}{r}" t="inlineStr"><is><t>{val}</t></is></c>'
    def row(r,u,l):return f'<row r="{r}">{cell("A",r,u)}{cell("T",r,l)}</row>'
    rows=row(1,"URL","Label")+row(2,"https://example.org/","legitimate")+row(3,"https://example.net/",label)
    f=io.BytesIO()
    with ZipFile(f,"w") as z:
        z.writestr("xl/workbook.xml",f'<workbook xmlns="{ns}" xmlns:r="{rel}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels",f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{rel}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml",f'<worksheet xmlns="{ns}"><sheetData>{rows}</sheetData>{extra}</worksheet>')
    return f.getvalue()

def frame(rows):
    return pd.DataFrame([(i+2,u,y) for i,(u,y) in enumerate(rows)],columns=["row_id","url","y"])

class AuditTests(unittest.TestCase):
    def test_pin(self):
        self.assertIn("pin_sha256",a.snapshot())

    def test_literal_labels(self):
        d=a.read_selected_workbook(workbook(),{0:1,1:1})
        self.assertEqual(d.y.tolist(),[0,1])
        self.assertEqual(d.row_id.tolist(),[2,3])
        with self.assertRaises(ValueError):a.read_selected_workbook(workbook("1"),{0:1,1:1})

    def test_reject_hyperlinks(self):
        with self.assertRaises(ValueError):
            a.read_selected_workbook(workbook(extra='<hyperlinks><hyperlink ref="A2"/></hyperlinks>'),{0:1,1:1})

    def test_clean_conflicts_and_loose_duplicates(self):
        raw=frame([("https://www.example.org/a/",0),("http://example.org/a",1),
                   ("https://example.net/",0),("http://www.example.net",0),
                   ("https://example.edu/x",1),("bad",0)])
        d,stages=a.clean_target(raw)
        self.assertEqual(d.row_id.tolist(),[4,6])
        self.assertEqual([len(x) for _,x in stages],[6,5,3,2])

    def test_union_exclusion_and_unusable_counts(self):
        d,_=a.clean_target(frame([("https://a.example.org/new",0),("https://example.net",1),("https://example.edu",0)]))
        keep,overlap,cov=a.exclude(d,[("one",iter(["b.example.org/old",""]), "a"),("two",iter(["http://example.net"]), "b")])
        self.assertEqual(keep.row_id.tolist(),[4])
        self.assertEqual(cov[0]["unusable_records"],1)
        self.assertEqual(sum(x["any_overlap_rows"] for x in overlap if x["reference"]=="union"),2)

    def test_structure_and_domain_weights(self):
        d,_=a.clean_target(frame([("https://www.example.org/path?q=1",0),("https://example.org",0),("http://example.net",1)]))
        report=a.cohort(d,"primary_test")
        self.assertFalse(report["eligible"]);self.assertEqual(report["benign_domains"],1)
        self.assertEqual(report["benign_largest_domain_share"],1)
        s=a.structure(d,"primary_test");self.assertEqual(s[0]["query_share"],.5);self.assertEqual(s[1]["https_share"],0)
        self.assertNotIn("example",str(s)+str(report))

    def test_raw_csv_includes_excluded_labels(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        with TemporaryDirectory() as t:
            f=Path(t)/"data.csv";f.write_text("URL,label\nhttps://example.org,invalid\n,0\n",encoding="utf-8")
            self.assertEqual(list(a.raw_csv(f,2)),["https://example.org",""])
            with self.assertRaises(ValueError):list(a.raw_csv(f,3))

    def test_empty_target_coverage(self):
        d,_=a.clean_target(frame([("https://example.org",0)]))
        d=d.iloc[:0]
        self.assertFalse(a.cohort(d,"primary_test")["eligible"])
        self.assertIsNone(a.structure(d,"primary_test")[0]["https_share"])


    def test_orchestration_aggregate_only(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        import json
        with TemporaryDirectory() as t:
            root=Path(t);args=SimpleNamespace(out=root/"result",archive="unused",data_dir=root)
            sources=[]
            for name in ("phiusiil","phishstorm","urlphish","wangchuk","phreshphish"):
                path=root/("metadata.csv" if name=="phreshphish" else name+".csv")
                path.write_text("synthetic")
                if name!="phreshphish":setattr(args,name,path)
                sources.append((name,iter(["http://example.org"] if name=="phiusiil" else []),a.p11.digest(path)))
            m=root/"download_manifest.json";m.write_text("synthetic")
            data=frame([("https://example.org",0),("https://private.example.net",1)])
            with patch.object(a,"load_target",return_value=(data,{"archive_sha256":"synthetic"})),patch.object(a,"reference_streams",return_value=iter(sources)),patch.object(a,"DOWNLOAD_SHA",a.p11.digest(m)),patch.object(a,"snapshot",return_value={"synthetic":"pin"}):
                a.run(args,{"synthetic":"pin"},{"winner":"host_hybrid_lr"})
            report=json.loads((args.out/"audit.json").read_text())
            self.assertFalse(report["eligible"]);self.assertFalse(report["predictions_run"])
            self.assertEqual(set(p.name for p in args.out.iterdir()),a.OUTPUTS|{"manifest.json"})
            self.assertNotIn("private.example.net","".join(p.read_text() for p in args.out.iterdir()))

if __name__=="__main__":unittest.main()
