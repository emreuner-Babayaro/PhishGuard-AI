"""Phase 12B: inspect immutable workbook schemas and aggregate counts without external scoring."""
import argparse
from collections import Counter
import hashlib
import io
import json
import posixpath
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile

from . import phase12b_prep as prep
from . import phase11 as p11

ROOT=Path(__file__).resolve().parents[1]
PROTOCOL=ROOT/"docs"/"PROTOCOL_PHASE12B_XLSX.md"
PIN=ROOT/"docs"/"PHASE12B_XLSX_PIN.json"
INSPECTION_SHA="7cf499d765d8953a152c2d7bf7fa1e9dbff7018edf402d5c3d007f86da42b549"
ARCHIVE_SHA="b7984b813b085395413025f00b78347595275012dfd012efbed4c474d41ff2dc"
ARCHIVE_BYTES=1775761857
PREP_SNAPSHOT={"code_sha256":"da2708684aec25ad74bf5382737e332aaecb03470d6657790546c012bbb53684",
               "protocol_sha256":"50bc070ef2daeb3f8bed53858b200cfecddbb9536b637bbcd3a59f4e710f8637",
               "pin_sha256":"8f62685af81990e9060cdd0e61b75faa4dacd04d5805b69cbf26e891365773b1"}
MEMBERS=[
    {"member_index":7074,"extension":".xlsx","uncompressed_bytes":4661126,"compressed_bytes":4455933,"crc32":"30aff20a","header_status":"format_requires_separate_review"},
    {"member_index":7075,"extension":".xlsx","uncompressed_bytes":6565830,"compressed_bytes":6081405,"crc32":"b411ed17","header_status":"format_requires_separate_review"}]
MAX_WORKBOOK=24*1024*1024
MAX_XML=96*1024*1024
MAX_TOTAL_XML=256*1024*1024
MAX_SHEETS=32
MAX_ROWS=200000
MAX_CELLS=4000000
MAX_SHARED=1000000
MAX_COL=16384
LABEL_TOKENS={"0","1","-1","0.0","1.0","-1.0","2","2.0","true","false","yes","no",
              "phishing","phish","legitimate","legit","benign","malicious","safe","good","bad",
              "normal","suspicious","nonphishing","non-phishing","non phishing"}
NAME_HINTS={"phishing","phish","legitimate","legit","benign","malicious","safe","tranco","phishtank",
            "normal","nonphishing","non","good","bad"}

def snapshot():
    value={"code_sha256":p11.digest(__file__),"protocol_sha256":p11.digest(PROTOCOL),"pin_sha256":p11.digest(PIN)}
    if p11.read_json(PIN)!={"phase":"12B-xlsx","code_sha256":value["code_sha256"],
        "protocol_sha256":value["protocol_sha256"],"inspection_sha256":INSPECTION_SHA,
        "archive_sha256":ARCHIVE_SHA,"prep_snapshot":PREP_SNAPSHOT,"members":MEMBERS}:
        raise ValueError("Phase 12B workbook pin differs.")
    if prep.snapshot()!=PREP_SNAPSHOT:raise ValueError("Phase 12B preparation source changed.")
    return value

def check_inspection(folder):
    d=Path(folder)
    p11.check_hash(d/"inspection.json",INSPECTION_SHA)
    m=p11.read_json(d/"manifest.json");p11.check_inventory(d,m,{"inspection.json"})
    a=p11.read_json(d/"inspection.json")
    if (m["phase"]!="12B-prep" or any(m[k]!=v for k,v in PREP_SNAPSHOT.items())
            or m["archive_sha256"]!=ARCHIVE_SHA or m["screen_manifest_sha256"]!=prep.SCREEN_MANIFEST_SHA
            or m["addendum_sha256"]!=prep.ADDENDUM_SHA or a["reviewed_execution"]!=PREP_SNAPSHOT
            or a["source"]!=prep.SOURCE or a["archive_sha256"]!=ARCHIVE_SHA
            or a["archive_bytes"]!=ARCHIVE_BYTES or a["archive_md5"]!=prep.SOURCE["archive_md5"]
            or a["table_inventory"]!=MEMBERS or a["tabular_members"]!=2
            or a["labels_inferred"] or a["training_run"] or a["predictions_run"]
            or a["embedded_urls_visited"] or a["external_cohort_audited"]):
        raise ValueError("Phase 12B original inspection differs.")
    return a

def tag(node):
    return node.tag.rsplit("}",1)[-1]

def hints(s):
    # Only a fixed vocabulary leaves memory; raw names and paths never exported.
    return sorted(set(re.findall(r"[a-z]+",s.lower()))&NAME_HINTS)

def one_child(node,name):
    children=[e for e in node if tag(e)==name]
    if len(children)>1:raise ValueError("Workbook cell structure ambiguous.")
    return children[0] if children else None

def text_runs(node):
    if node is None:return ""
    # Excel rich-text <r><t> runs; phonetic annotations are not cell text.
    return "".join((e.text or "") for child in node
                  for e in ([child] if tag(child)=="t" else list(child) if tag(child)=="r" else [])
                  if tag(e)=="t")

class Workbook:
    """Bounded, inert OOXML reader. Never executes formulas, follows links or extracts files."""
    def __init__(self,data):
        if len(data)>MAX_WORKBOOK:raise ValueError("Workbook size limit exceeded.")
        self.z=zipfile.ZipFile(io.BytesIO(data))
        self.names=set(self.z.namelist())
        if len(self.names)!=len(self.z.namelist()):
            self.z.close();raise ValueError("Workbook duplicate internal path.")
        self.total=0
    def __enter__(self):return self
    def __exit__(self,*args):self.z.close()
    def xml_bytes(self,name):
        info=self.z.getinfo(name)
        if info.file_size>MAX_XML or self.total+info.file_size>MAX_TOTAL_XML or info.flag_bits&1:
            raise ValueError("Workbook XML size or encryption limit exceeded.")
        content=self.z.read(info)
        self.total+=len(content)
        # Only UTF-8/ASCII XML; prohibit DTD/entity declarations and alternative
        # encodings that could obscure declaration checks. No external resolver.
        if b"\x00" in content:
            raise ValueError("Workbook XML unsupported encoding.")
        if re.search(br"<!\s*(?:DOCTYPE|ENTITY)",content,re.I):
            raise ValueError("Workbook XML contains a forbidden declaration.")
        decl=re.match(br"\s*<\?xml[^>]*encoding\s*=\s*['\"]([^'\"]+)",content.removeprefix(b"\xef\xbb\xbf"),re.I)
        if decl and decl[1].lower() not in (b"utf-8",b"utf8",b"us-ascii",b"ascii"):
            raise ValueError("Workbook XML unsupported encoding.")
        return content
    def xml(self,name):return ET.fromstring(self.xml_bytes(name))
    def shared(self):
        name="xl/sharedStrings.xml"
        if name not in self.names:return []
        values=[]
        for _,e in ET.iterparse(io.BytesIO(self.xml_bytes(name)),events=("end",)):
            if tag(e)=="si":
                values.append(text_runs(e));e.clear()
                if len(values)>MAX_SHARED:raise ValueError("Workbook shared string limit exceeded.")
        return values
    def sheets(self):
        root=self.xml("xl/workbook.xml");rels=self.xml("xl/_rels/workbook.xml.rels")
        rel={}
        for e in rels:
            if tag(e)!="Relationship":continue
            rid=e.get("Id")
            if not rid or rid in rel:raise ValueError("Workbook ambiguous relationship.")
            rel[rid]=e
        out=[];seen=set()
        for e in root.iter():
            if tag(e)!="sheet":continue
            ids=[value for key,value in e.attrib.items() if key.rsplit("}",1)[-1]=="id"]
            if len(ids)!=1 or ids[0] not in rel:raise ValueError("Workbook sheet relationship missing.")
            link=rel[ids[0]]
            if link.get("TargetMode","Internal").lower()!="internal" or not link.get("Type","").endswith("/worksheet"):
                raise ValueError("Workbook sheet is not a supported internal worksheet.")
            target=link.get("Target","")
            if not target or "\\" in target or ":" in target or any(x==".." for x in target.split("/")) or "%" in target:
                raise ValueError("Workbook unsupported worksheet path.")
            name=posixpath.normpath(target.lstrip("/") if target.startswith("/") else "xl/"+target)
            if not name.startswith("xl/worksheets/") or name not in self.names or name in seen:
                raise ValueError("Workbook worksheet path missing or ambiguous.")
            seen.add(name)
            state=e.get("state","visible")
            out.append((len(out),hints(e.get("name","")),state if state in {"visible","hidden","veryHidden"} else "unknown",name))
        if not out or len(out)>MAX_SHEETS:raise ValueError("Workbook sheet inventory invalid.")
        return out

def col_index(ref,row_num):
    m=re.fullmatch(r"([A-Z]{1,3})([1-9][0-9]*)",ref or "")
    if not m or int(m[2])!=row_num:raise ValueError("Workbook cell coordinate invalid.")
    n=0
    for c in m[1]:n=n*26+ord(c)-64
    if n>MAX_COL:raise ValueError("Workbook column limit exceeded.")
    return n-1

def cell_value(cell,shared):
    if one_child(cell,"f") is not None:return "formula",""
    kind=cell.get("t","n");value=one_child(cell,"v")
    if kind=="inlineStr":return "text",text_runs(one_child(cell,"is"))
    if value is None or value.text is None:return "blank",""
    raw=value.text
    if kind=="s":
        if not re.fullmatch(r"[0-9]+",raw) or int(raw)>=len(shared):
            raise ValueError("Workbook invalid shared-string reference.")
        return "text",shared[int(raw)]
    if kind=="str":return "text",raw
    if kind in {"n","b"}:return "scalar",raw
    return "unsupported",""

def classify_url(kind,value):
    if kind in {"blank","formula","unsupported"}:return kind
    if not value.strip():return "blank"
    if kind!="text":return "nontext"
    # Offline format check only, not URL validation/provenance/identity.
    try:
        u=urlsplit(value.strip())
        if u.scheme.lower() in {"http","https"} and u.hostname:
            return "http_https_host_text"
    except ValueError:pass
    return "other_text"

def classify_label(kind,value):
    if kind in {"blank","formula","unsupported"}:return kind
    token=value.strip().lower()
    if not token:return "blank"
    return token if token in LABEL_TOKENS else "other_value"

def header_profile(cells):
    found=[]
    for index,(kind,value) in sorted(cells.items()):
        if kind!="text":continue
        label,key=prep.normalize_header(value)
        if key is not None:found.append({"index":index,"kind":label,"normalized_identifier":key})
    return found

def profile_sheet(wb,sheet,shared):
    index,name_hints,state,path=sheet
    header=None;header_cells={};identified=[];url_cols=[];label_cols=[]
    counts={};label_counts={};data_rows=0;nonempty_rows=0;cells_seen=0;sheet_rows=0;last_row=0;hyperlinks=0
    for _,e in ET.iterparse(io.BytesIO(wb.xml_bytes(path)),events=("end",)):
        t=tag(e)
        if t=="hyperlink":hyperlinks+=1;e.clear()
        if t!="row":continue
        rowstr=e.get("r","")
        if not re.fullmatch(r"[1-9][0-9]*",rowstr):raise ValueError("Workbook row coordinate invalid.")
        rn=int(rowstr)
        if rn<=last_row or rn>1048576:raise ValueError("Workbook row order invalid.")
        last_row=rn;sheet_rows+=1
        if sheet_rows>MAX_ROWS:raise ValueError("Workbook row limit exceeded.")
        cells={}
        for child in e:
            if tag(child)!="c":continue
            col=col_index(child.get("r"),rn)
            if col in cells:raise ValueError("Workbook duplicate cell.")
            cells[col]=cell_value(child,shared);cells_seen+=1
            if cells_seen>MAX_CELLS:raise ValueError("Workbook cell limit exceeded.")
        live=any(k in {"formula","unsupported"} or bool(v.strip()) for k,v in cells.values())
        if not live:e.clear();continue
        nonempty_rows+=1
        if header is None:
            header=rn;header_cells=cells;identified=header_profile(cells)
            url_cols=[v["index"] for v in identified if v["kind"]=="url_candidate"]
            label_cols=[v["index"] for v in identified if v["kind"]=="label_candidate"]
            counts={i:Counter() for i in url_cols};label_counts={i:Counter() for i in label_cols}
        else:
            data_rows+=1
            for i in url_cols:counts[i][classify_url(*cells.get(i,("blank","")))]+=1
            for i in label_cols:label_counts[i][classify_label(*cells.get(i,("blank","")))]+=1
        e.clear()
    return {"sheet_index":index,"sheet_name_hints":name_hints,"sheet_state":state,
            "physical_rows":sheet_rows,"nonempty_rows":nonempty_rows,"first_nonempty_row_as_header":header,
            "header_column_span":max(header_cells,default=-1)+1,
            "header_status":"recognized_identifiers_only" if identified else "unrecognized_first_row",
            "nonempty_rows_after_header":data_rows,"data_rows_are_not_validated_urls":True,
            "identified_columns":identified,"url_candidate_indices":url_cols,"label_candidate_indices":label_cols,
            "url_cell_profiles":[{"index":i,"counts":dict(sorted(counts[i].items()))} for i in url_cols],
            "label_cell_profiles":[{"index":i,"unmapped_counts":dict(sorted(label_counts[i].items()))} for i in label_cols],
            "hyperlink_elements_count":hyperlinks,"hyperlink_targets_read":False}

def profile_workbook(data):
    with Workbook(data) as wb:
        sheets=wb.sheets();shared=wb.shared()
        reports=[profile_sheet(wb,sheet,shared) for sheet in sheets]
    return {"workbook_sha256":hashlib.sha256(data).hexdigest(),"sheet_count":len(reports),"sheets":reports}

def profile_archive(path,members=MEMBERS):
    results=[]
    with zipfile.ZipFile(path) as outer:
        inventory=outer.infolist()
        for expected in members:
            i=expected["member_index"];info=inventory[i]
            if (PurePosixPath(info.filename.replace("\\","/")).suffix.lower()!=".xlsx"
                    or info.file_size!=expected["uncompressed_bytes"] or info.compress_size!=expected["compressed_bytes"]
                    or f"{info.CRC:08x}"!=expected["crc32"] or info.file_size>MAX_WORKBOOK or info.flag_bits&1):
                raise ValueError("Workbook member identity differs.")
            print(f"Inspecting workbook member {i}; inert OOXML only",flush=True)
            data=outer.read(info)
            name=PurePosixPath(info.filename.replace("\\","/")).stem
            results.append({"member_index":i,"filename_hints":hints(name),**profile_workbook(data)})
    return results

def run(args,initial,ref):
    root=Path(args.out);tmp=root.with_name(root.name+".partial")
    if root.exists() or tmp.exists():raise FileExistsError
    print("Rechecking exact previously inspected archive...",flush=True)
    ident=prep.hash_archive(args.archive)
    if ident["archive_sha256"]!=ARCHIVE_SHA or ident["archive_bytes"]!=ARCHIVE_BYTES:
        raise ValueError("Phase 12B archive identity differs.")
    workbooks=profile_archive(args.archive)
    if snapshot()!=initial:raise ValueError("Phase 12B workbook source changed.")
    report={"phase":"12B-xlsx","reviewed_execution":initial,"prep_inspection_sha256":INSPECTION_SHA,
            "reference":ref,"source":prep.SOURCE,**ident,"workbooks":workbooks,
            "labels_mapped":False,"label_counts_are_unmapped":True,"raw_rows_printed":False,
            "archive_extracted":False,"embedded_urls_visited":False,"training_run":False,
            "predictions_run":False,"external_cohort_audited":False}
    tmp.mkdir(parents=True)
    p11.write_json(tmp/"workbook_inspection.json",report)
    p11.write_json(tmp/"manifest.json",{"phase":"12B-xlsx","outputs_sha256":{
        "workbook_inspection.json":p11.digest(tmp/"workbook_inspection.json")},
        "archive_sha256":ARCHIVE_SHA,"prep_inspection_sha256":INSPECTION_SHA,**initial})
    tmp.rename(root)
    print(json.dumps(report,indent=2),flush=True)
    print("Workbook inspection SHA-256: "+p11.digest(root/"workbook_inspection.json"),flush=True)
    print("STOP after schema profiling: no label mapping, overlap filtering, fitting or scoring.",flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("verify","inspect"))
    parser.add_argument("--archive")
    parser.add_argument("--audit-dir",default="results_phase12a_v11_audit")
    parser.add_argument("--screen-dir",default="results_phase12a_v11_screen")
    parser.add_argument("--inspection-dir",default="results_phase12b_inspect")
    parser.add_argument("--out",default="results_phase12b_xlsx")
    args=parser.parse_args()
    try:
        initial=snapshot();ref=prep.verify_reference(args.audit_dir,args.screen_dir);check_inspection(args.inspection_dir)
        print("Phase 12A results, addendum, prep pin and original Phase 12B archive-inspection hashes verified.",flush=True)
        if args.command=="verify":
            print(json.dumps({"pin":initial,"reference":ref,"archive_sha256":ARCHIVE_SHA},indent=2))
            print("No workbook loaded, model fitting or predictions.");return 0
        if not args.archive:raise ValueError("Archive path is required.")
        run(args,initial,ref)
    except FileExistsError:
        print("STOPPED: Output exists; preserve it.",file=sys.stderr);return 1
    except Exception as exc:
        allowed=("Phase 12","Workbook","Archive MD5","Archive path","Hash changed:")
        msg=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(allowed) else type(exc).__name__
        print("STOPPED: "+msg+" Preserve previous records.",file=sys.stderr);return 1
    return 0

if __name__=="__main__":raise SystemExit(main())
