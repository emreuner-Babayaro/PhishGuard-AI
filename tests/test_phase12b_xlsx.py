"""Synthetic OOXML inspection tests; no real URLs, network, or model scores."""
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from phishguard import phase12b_xlsx as x

NS="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
P="http://schemas.openxmlformats.org/package/2006/relationships"

def workbook(rows,shared=None,target="worksheets/sheet1.xml",target_mode="",extra="",sheet_name="Phishing synthetic"):
    buf=io.BytesIO()
    wb=f'<workbook xmlns="{NS}" xmlns:r="{R}"><sheets><sheet name="{sheet_name}" sheetId="1" r:id="rId1"/></sheets></workbook>'
    rel=f'<Relationships xmlns="{P}"><Relationship Id="rId1" Type="{R}/worksheet" Target="{target}" {target_mode}/></Relationships>'
    sh=f'<worksheet xmlns="{NS}" xmlns:r="{R}"><sheetData>{rows}</sheetData>{extra}</worksheet>'
    with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/workbook.xml",wb);z.writestr("xl/_rels/workbook.xml.rels",rel)
        z.writestr("xl/worksheets/sheet1.xml",sh)
        if shared is not None:z.writestr("xl/sharedStrings.xml",f'<sst xmlns="{NS}">{shared}</sst>')
    return buf.getvalue()

def inline(ref,value):
    return f'<c r="{ref}" t="inlineStr"><is><t>{value}</t></is></c>'

def row(num,*cells):return f'<row r="{num}">{"".join(cells)}</row>'

class Tests(unittest.TestCase):
    def test_pin(self):
        self.assertIn("code_sha256",x.snapshot())

    def test_inline_strings_and_redaction(self):
        rows=row(1,inline("A1","URL"),inline("B1","Class Label"),inline("C1","secret_heading"))+row(2,
              inline("A2","https://private.example/x"),inline("B2","phishing"),inline("C2","private_content"))+row(3,
              inline("A3","other_text"),inline("B3","unknown_secret"))
        r=x.profile_workbook(workbook(rows))
        s=r["sheets"][0]
        self.assertEqual(s["nonempty_rows_after_header"],2)
        self.assertEqual(s["url_cell_profiles"],[{"index":0,"counts":{"http_https_host_text":1,"other_text":1}}])
        self.assertEqual(s["label_cell_profiles"],[{"index":1,"unmapped_counts":{"other_value":1,"phishing":1}}])
        self.assertEqual(s["sheet_name_hints"],["phishing"])
        for private in ("private.example","secret_heading","private_content","unknown_secret","other_text\""):
            # other_text is also the fixed diagnostic category, so exclude that fixed key.
            if private.startswith("other_text"):continue
            self.assertNotIn(private,json.dumps(r))

    def test_shared_strings_and_formula_ignored(self):
        shared="<si><r><t>U</t></r><r><t>RL</t></r></si><si><t>Label</t></si><si><t>https://private.example/</t></si>"
        rows=row(1,'<c r="A1" t="s"><v>0</v></c>','<c r="B1" t="s"><v>1</v></c>')+row(2,
                '<c r="A2" t="s"><v>2</v></c>','<c r="B2"><v>1</v></c>')+row(3,
                '<c r="A3" t="str"><f>SECRET_FORMULA</f><v>https://private.example/</v></c>',
                '<c r="B3"><v>0</v></c>')
        r=x.profile_workbook(workbook(rows,shared=shared,extra='<hyperlinks><hyperlink ref="A2" r:id="opaque"/></hyperlinks>'))
        s=r["sheets"][0]
        self.assertEqual(s["url_cell_profiles"][0]["counts"],{"formula":1,"http_https_host_text":1})
        self.assertEqual(s["label_cell_profiles"][0]["unmapped_counts"],{"0":1,"1":1})
        self.assertEqual(s["hyperlink_elements_count"],1)
        self.assertFalse(s["hyperlink_targets_read"])
        self.assertNotIn("SECRET_FORMULA",json.dumps(r));self.assertNotIn("private.example",json.dumps(r))

    def test_nonempty_header_and_missing_cells(self):
        rows=row(1)+row(3,inline("A3","Domain"),inline("C3","Label"))+row(5,inline("A5","example.test"))+row(6,
               '<c r="C6"><v>0</v></c>')
        p=x.profile_workbook(workbook(rows))["sheets"][0]
        self.assertEqual(p["first_nonempty_row_as_header"],3)
        self.assertEqual(p["header_column_span"],3)
        self.assertEqual(p["url_cell_profiles"][0]["counts"],{"blank":1,"other_text":1})
        self.assertEqual(p["label_cell_profiles"][0]["unmapped_counts"],{"0":1,"blank":1})

    def test_external_relationship_rejected(self):
        with self.assertRaises(ValueError):
            x.profile_workbook(workbook(row(1,inline("A1","URL")),target="https://private.example/",target_mode='TargetMode="External"'))

    def test_duplicate_cell_rejected(self):
        with self.assertRaises(ValueError):x.profile_workbook(workbook(row(1,inline("A1","URL"),inline("A1","Label"))))

    def test_forbidden_xml_declaration(self):
        data=workbook(row(1,inline("A1","URL")))
        buf=io.BytesIO()
        with zipfile.ZipFile(data if hasattr(data,"read") else io.BytesIO(data)) as old,zipfile.ZipFile(buf,"w") as z:
            for name in old.namelist():
                raw=old.read(name)
                if name.endswith("sheet1.xml"):raw=b'<!DOCTYPE worksheet [<!ENTITY a SYSTEM "file:///example">]>'+raw
                z.writestr(name,raw)
        with self.assertRaises(ValueError):x.profile_workbook(buf.getvalue())

    def test_outer_member_identity_and_no_screenshot_read(self):
        with TemporaryDirectory() as d:
            data=workbook(row(1,inline("A1","url"))+row(2,inline("A2","https://private.example")))
            path=Path(d)/"outer.zip"
            with zipfile.ZipFile(path,"w",zipfile.ZIP_DEFLATED) as z:
                z.writestr("images/other.png",b"not inspected")
                z.writestr("Legitimate dataset.xlsx",data)
            with zipfile.ZipFile(path) as z:
                i=z.infolist()[1];m={"member_index":1,"uncompressed_bytes":i.file_size,
                    "compressed_bytes":i.compress_size,"crc32":f"{i.CRC:08x}"}
            result=x.profile_archive(path,[m])
            self.assertEqual(result[0]["filename_hints"],["legitimate"])
            self.assertEqual(result[0]["workbook_sha256"],hashlib.sha256(data).hexdigest())
            m["crc32"]="00000000"
            with self.assertRaises(ValueError):x.profile_archive(path,[m])

if __name__=="__main__":unittest.main()
