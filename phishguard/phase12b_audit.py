"""Phase 12B: frozen, offline external cohort audit only."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import time
import xml.etree.ElementTree as ET
from zipfile import ZipFile

import numpy as np
import pandas as pd

from . import phase11 as p11, phase12b_prep as prep, phase12b_xlsx as xlsx
from . import phase5 as p5, phase9 as p9, phase7_audit as p7
from .data import canonical
from .features import parse, domain_group
from .phishstorm import loose, plausible
from .phishstorm_input import CSV_SHA256

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT / "docs/PROTOCOL_PHASE12B_AUDIT.md"
PIN = ROOT / "docs/PHASE12B_AUDIT_PIN.json"
XLSX_SHA = "60624407469196baff9b18fb9f352f4273afb52f3322d84c9394da61ebf17982"
XLSX_PIN = {"code_sha256":"abe605c89b29850cbfd435e7092d31bc8a5867417d531ac1f66394f0e858e0f7",
            "protocol_sha256":"9dfa1f3359ecee0c295b7b758b4225b29f0d0cd1b1c814ffe3cf676f5cdb3a12",
            "pin_sha256":"987d370de72f7a3dfd3316d32748adf475f52b0d6e284d69103c255fd5c16737"}
WORKBOOK_SHA = "8d31dd0b56aab1f72c2423dd8a12ea5e42501b49164f495f27a03b0901dd450d"
MEMBER = 7075
COUNTS = {0:28359, 1:31641}
MAP = {"legitimate":0, "phishing":1}
META_SHA = "91829a54aa0a5cc20532927a59e0f2516a4ac90dad9ea101d843ce6f1e88eeb0"
DOWNLOAD_SHA = "76470d9099cbfdcb294cf2cf721e3fff74047f2a37dc32709496a22ea45018aa"
REVISION = "eca603e0ecd4f698f8d4d226c088659e72681239"
HELPERS = {'phase5.py': '6f042d18e77e0ffe3cfc8465a2fe44c71c695a33c46f52060b8e4f68df0960e2', 'phase9.py': '20ff0239a519979abddf7ffb3f963ae65a1fd68c58b464efdd6077ce224916a3', 'phase7_audit.py': '8df97abe692fe923d12c5708d3a0a15d1e84cfa3d5140e40ba7b520b2e87e50c', 'phishstorm_input.py': '0a755ac2e33f6715d35e02d5a66e1dc08980594d3e8fe3fa85aa32482bd0c2ca', 'phase11.py': '25cafd41365d07955c1d38abed6bcaf046e40aa5e7bdcdcd99b7c57543dceae3', 'phase9_download.py': '76655155e6044060cdcafa68ec78ba969d52b03e899a071fc71c64c9bc77037b', 'features.py': 'e79cc8da4deea028b790c5da553b1c6dd55211d85c6a2b8d1c6ab7a1e9ffcab0', 'data.py': 'd57bf485b6c9dfadca9b1df5daaa2967b2bbaf355e007615a99dd38f8c47e18f', 'phishstorm.py': 'f4b0dc84124841a91543fefdc7212ed688f7e53eb9ef7ede031c0bceb0313c72'}
KEYS = ("domain","key","loose_key")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
MIN_ROWS, MIN_DOMAINS = 500, 100
OUTPUTS = {"audit.json","cohorts.csv","attrition.csv","overlap.csv","structure_shares.csv","reference_coverage.csv"}

def snapshot():
    s = {"code_sha256":p11.digest(__file__), "protocol_sha256":p11.digest(PROTOCOL),
         "pin_sha256":p11.digest(PIN)}
    expected = {"phase":"12B-audit","code_sha256":s["code_sha256"],"protocol_sha256":s["protocol_sha256"],
                "xlsx_inspection_sha256":XLSX_SHA,"workbook_sha256":WORKBOOK_SHA,"xlsx_pin":XLSX_PIN,
                "historical_metadata_sha256":META_SHA,"historical_download_manifest_sha256":DOWNLOAD_SHA}
    expected["helper_sha256"] = HELPERS
    if p11.read_json(PIN) != expected or xlsx.snapshot() != XLSX_PIN:
        raise ValueError("Phase 12B audit pin or prior source differs.")
    for name,sha in HELPERS.items():
        p11.check_hash(ROOT/"phishguard"/name,sha)
    return s

def verify(args):
    initial = snapshot()
    ref = prep.verify_reference(args.audit_dir,args.screen_dir)
    xlsx.check_inspection(args.inspection_dir)
    d = Path(args.xlsx_dir)
    p11.check_hash(d/"workbook_inspection.json",XLSX_SHA)
    m = p11.read_json(d/"manifest.json")
    p11.check_inventory(d,m,{"workbook_inspection.json"})
    a = p11.read_json(d/"workbook_inspection.json")
    if (m["phase"]!="12B-xlsx" or any(m[k]!=v for k,v in XLSX_PIN.items())
        or m["archive_sha256"]!=xlsx.ARCHIVE_SHA or m["prep_inspection_sha256"]!=xlsx.INSPECTION_SHA
        or a["reviewed_execution"]!=XLSX_PIN or a["archive_sha256"]!=xlsx.ARCHIVE_SHA
        or a["source"]!=prep.SOURCE or a["reference"]!=ref or a["prep_inspection_sha256"]!=xlsx.INSPECTION_SHA
        or any(a[k] is not False for k in ("labels_mapped","archive_extracted","embedded_urls_visited","training_run","predictions_run","external_cohort_audited"))):
        raise ValueError("Phase 12B workbook inspection differs.")
    matches = [w for w in a["workbooks"] if w["member_index"]==MEMBER]
    if len(matches)!=1 or len(a["workbooks"])!=2:
        raise ValueError("Phase 12B workbook inventory differs.")
    w=matches[0]; sh=w["sheets"][0]
    if (w["workbook_sha256"]!=WORKBOOK_SHA or w["sheet_count"]!=1 or sh["sheet_index"]!=0
        or sh["sheet_state"]!="visible" or sh["first_nonempty_row_as_header"]!=1
        or sh["nonempty_rows_after_header"]!=sum(COUNTS.values()) or sh["url_candidate_indices"]!=[0]
        or sh["label_candidate_indices"]!=[19] or sh["label_cell_profiles"]!=[
        {"index":19,"unmapped_counts":{"legitimate":28359,"phishing":31641}}]):
        raise ValueError("Phase 12B selected workbook schema differs.")
    return initial,ref

def read_selected_workbook(data, expected=COUNTS):
    """Only URL and literal label fields are retained in memory."""
    rows=[]
    with xlsx.Workbook(data) as wb:
        sheets=wb.sheets()
        if len(sheets)!=1 or sheets[0][2]!="visible":
            raise ValueError("Workbook selected sheet differs.")
        shared=wb.shared()
        last=0; seen_header=False; cells_seen=0
        for _,e in ET.iterparse(io.BytesIO(wb.xml_bytes(sheets[0][3])),events=("end",)):
            tag=xlsx.tag(e)
            if tag=="hyperlink":raise ValueError("Workbook hyperlink unexpected.")
            if tag!="row":continue
            rn=int(e.get("r","0"))
            if rn<=last or rn>1048576:raise ValueError("Workbook row coordinates differ.")
            last=rn
            cells={}; seen=set()
            for c in e:
                if xlsx.tag(c)!="c":continue
                idx=xlsx.col_index(c.get("r"),rn)
                if idx in seen:raise ValueError("Workbook duplicate column.")
                seen.add(idx);cells_seen+=1
                if cells_seen>xlsx.MAX_CELLS:raise ValueError("Workbook cell limit exceeded.")
                if rn==1 or idx in (0,19):cells[idx]=xlsx.cell_value(c,shared)
            if rn==1:
                ids=xlsx.header_profile(cells)
                if (max(cells,default=-1)!=19 or [i["index"] for i in ids if i["kind"]=="url_candidate"]!=[0]
                    or [i["index"] for i in ids if i["kind"]=="label_candidate"]!=[19]
                    or cells.get(0,("", ""))[1].strip().lower()!="url"
                    or cells.get(19,("", ""))[1].strip().lower()!="label"):
                    raise ValueError("Workbook header differs.")
                seen_header=True
            else:
                uk,u=cells.get(0,("blank",""));lk,l=cells.get(19,("blank",""))
                token=l.strip().lower()
                if lk!="text" or token not in MAP or uk!="text":
                    raise ValueError("Workbook literal URL or label type differs.")
                rows.append((rn,u,MAP[token]))
            e.clear()
    d=pd.DataFrame(rows,columns=["row_id","url","y"])
    if not seen_header or len(d)!=sum(expected.values()) or d.y.value_counts().to_dict()!=expected:
        raise ValueError("Workbook published class counts differ.")
    return d

def load_target(path):
    ident=prep.hash_archive(path)
    if ident["archive_sha256"]!=xlsx.ARCHIVE_SHA or ident["archive_bytes"]!=xlsx.ARCHIVE_BYTES:
        raise ValueError("Phase 12B archive identity differs.")
    with ZipFile(path) as z:
        info=z.infolist()[MEMBER]
        if info.file_size>xlsx.MAX_WORKBOOK or info.flag_bits&1:raise ValueError("Workbook size or encryption differs.")
        data=z.read(info)
    if hashlib.sha256(data).hexdigest()!=WORKBOOK_SHA:raise ValueError("Workbook selected hash differs.")
    return read_selected_workbook(data),ident

def identity(u, explicit=False):
    if not isinstance(u,str) or not u.strip():return None
    if explicit and (CONTROL.search(u) or not re.match(r"(?i)^https?://",u.strip())):return None
    u=u.strip()
    _,parts,host=parse(u)
    # Historical references include parseable hosts even when excluded by earlier labels/date/cleaning.
    if not host or (explicit and not plausible(u)):return None
    domain=domain_group(u)
    if not domain:return None
    return domain,canonical(u),loose(u)

def class_counts(d):
    return {int(y):int((d.y==y).sum()) for y in (0,1)}

def clean_target(raw):
    d=raw.copy()
    ids=[identity(u,True) for u in d.url]
    valid=np.array([i is not None for i in ids],dtype=bool)
    stages=[("raw",d),("valid",d.loc[valid])]
    d=d.loc[valid].copy()
    d[list(KEYS)]=pd.DataFrame([i for i in ids if i is not None],columns=KEYS,index=d.index)
    # Exclude all contradictory exact/loose identity rows before keeping one.
    conflict=(d.groupby("key").y.transform("nunique")>1)|(d.groupby("loose_key").y.transform("nunique")>1)
    d=d.loc[~conflict].copy();stages.append(("nonconflicting",d))
    d=d.drop_duplicates("key").drop_duplicates("loose_key").copy()
    stages.append(("deduplicated",d))
    return d,stages

def raw_csv(path, expected):
    with open(path,encoding="utf-8-sig",newline="") as f:
        r=csv.reader(f,strict=True);h=next(r)
        cols=[i for i,x in enumerate(h) if x.strip().casefold()=="url"]
        if len(cols)!=1:raise ValueError("Historical URL column differs.")
        count=0
        for rec in r:
            if len(rec)!=len(h):raise ValueError("Historical CSV record differs.")
            count+=1;yield rec[cols[0]]
        if count!=expected:raise ValueError("Historical raw row count differs.")

def raw_phishstorm(path):
    # Recover the first CSV field from all physical nonblank lines, including
    # rows with malformed trailing fields or invalid labels; never repair URLs.
    with ZipFile(path) as z:
        if z.namelist().count("urlset.csv")!=1:raise ValueError("Historical PhishStorm member differs.")
        content=z.read("urlset.csv")
    if hashlib.sha256(content).hexdigest()!=CSV_SHA256:raise ValueError("Historical PhishStorm CSV hash differs.")
    lines=content.decode("latin-1").split("\n")
    h=next(csv.reader([lines[0].rstrip("\r")],strict=True))
    if len(h)!=14 or h[0]!="domain" or h[-1]!="label":raise ValueError("Historical PhishStorm header differs.")
    for line in lines[1:]:
        if not line.strip():continue
        try:
            # A CSV reader over the first field alone can recover it even if
            # the later fields are damaged. Strict full-line parser first.
            fields=next(csv.reader([line.rstrip("\r")],strict=True))
            yield fields[0] if fields else None
        except (csv.Error,StopIteration):
            match=re.match(r'^("(?:[^"]|"")*"|[^,"]*)(?:,|$)',line)
            if match:
                try:yield next(csv.reader([match[1]],strict=True))[0]
                except (csv.Error,StopIteration,IndexError):yield None
            else:yield None

def reference_streams(args):
    paths={k:getattr(args,k) for k in p5.SOURCES}
    hashes,versions=p5.verify_inputs(paths)
    p11.check_hash(args.wangchuk,p7.WANGCHUK_HASH)
    p11.check_hash(Path(args.data_dir)/"metadata.csv",META_SHA)
    p11.check_hash(Path(args.data_dir)/"download_manifest.json",DOWNLOAD_SHA)
    raw,m,manifest_sha=p9.load_projection(args.data_dir)
    if manifest_sha!=DOWNLOAD_SHA or m["revision"]!=REVISION or m["metadata_sha256"]!=META_SHA:
        raise ValueError("Historical PhreshPhish projection differs.")
    for name,stream,sha in (
        ("phiusiil",raw_csv(args.phiusiil,235795),hashes["phiusiil"]),
        ("phishstorm",raw_phishstorm(args.phishstorm),hashes["phishstorm"]),
        ("urlphish",raw_csv(args.urlphish,116600),hashes["urlphish"]),
        ("wangchuk",raw_csv(args.wangchuk,149726),p7.WANGCHUK_HASH),
        ("phreshphish",iter(raw.url),META_SHA)):
        yield name,stream,sha

def exclude(target,references):
    """Keep only target-matching identities in memory; aggregate counts by source."""
    wanted={k:set(target[k]) for k in KEYS}
    union=np.zeros((len(target),len(KEYS)),dtype=bool)
    overlap=[];coverage=[]
    def report(name,m):
        for y in (0,1):
            mask=target.y.to_numpy()==y
            overlap.append({"reference":name,"y":y,"target_rows":int(mask.sum()),
                **{k+"_overlap_rows":int(m[mask,i].sum()) for i,k in enumerate(KEYS)},
                "any_overlap_rows":int(m[mask].any(axis=1).sum())})
    for name,stream,sha in references:
        print("Auditing historical reference: "+name,flush=True)
        hits={k:set() for k in KEYS}; total=usable=0
        for u in stream:
            total+=1;i=identity(u)
            if i is None:continue
            usable+=1
            for k,v in zip(KEYS,i):
                if v in wanted[k]:hits[k].add(v)
        m=np.column_stack([target[k].isin(hits[k]).to_numpy() for k in KEYS])
        union|=m;report(name,m)
        coverage.append({"reference":name,"sha256":sha,"raw_records":total,
            "parseable_host_records":usable,"unusable_records":total-usable})
    report("union",union)
    keep=target.loc[~union.any(axis=1)].copy()
    return keep,overlap,coverage

def cohort(d,name):
    row={"subset":name,"rows":len(d),"domains":int(d.domain.nunique()),
         "ordered_worksheet_row_sha256":hashlib.sha256(np.asarray(d.row_id,dtype="<i8").tobytes()).hexdigest()}
    for y,label in ((0,"benign"),(1,"phishing")):
        s=d.loc[d.y==y];freq=s.domain.value_counts();n=len(s)
        row.update({label+"_rows":n,label+"_domains":len(freq),
                    label+"_largest_domain_share":float(freq.iloc[0]/n) if n else None,
                    label+"_largest_1pct_domain_share":float(freq.iloc[:max(1,int(np.ceil(len(freq)*.01)))].sum()/n) if n else None})
    row["eligible"]=all(row[x+"_rows"]>=MIN_ROWS and row[x+"_domains"]>=MIN_DOMAINS for x in ("benign","phishing"))
    return row

def structure(d,name):
    out=[]
    for y,label in ((0,"benign"),(1,"phishing")):
        s=d.loc[d.y==y];n=len(s);counts=np.zeros(4,dtype=np.int64)
        for u in s.url:
            _,p,h=parse(u);counts+=(p.scheme.lower()=="https",h.lower().startswith("www."),p.path not in ("","/"),bool(p.query))
        out.append({"subset":name,"label":label,"rows":n,**{k:float(v/n) if n else None for k,v in zip(
            ("https_share","www_share","nonroot_path_share","query_share"),counts)}})
    return out

def run(args,initial,ref):
    out=Path(args.out);tmp=out.with_name(out.name+".partial")
    if out.exists() or tmp.exists():raise FileExistsError
    print("1/4 Reading only pinned workbook 7075 as inert data.",flush=True)
    raw,archive=load_target(args.archive)
    target,stages=clean_target(raw)
    print("2/4 Verifying historical corpora and removing all matched identities.",flush=True)
    keep,overlap,coverage=exclude(target,reference_streams(args))
    for name,path in (("phiusiil",args.phiusiil),("phishstorm",args.phishstorm),("urlphish",args.urlphish),("wangchuk",args.wangchuk),("phreshphish",Path(args.data_dir)/"metadata.csv")):
        p11.check_hash(path,next(v["sha256"] for v in coverage if v["reference"]==name))
    p11.check_hash(Path(args.data_dir)/"download_manifest.json",DOWNLOAD_SHA)
    stages.append(("primary_test",keep))
    attrition=[];previous=None
    for name,d in stages:
        now=class_counts(d)
        attrition.append({"stage":name,"rows":len(d),"benign_rows":now[0],"phishing_rows":now[1],
                         "removed_benign":0 if previous is None else previous[0]-now[0],
                         "removed_phishing":0 if previous is None else previous[1]-now[1]})
        previous=now
    print("3/4 Checking class coverage and URL structure. No fitting or scoring.",flush=True)
    cohorts=[cohort(target,"deduplicated"),cohort(keep,"primary_test")]
    shares=structure(target,"deduplicated")+structure(keep,"primary_test")
    a,b=shares[-2:]
    diffs={k:abs(a[k]-b[k]) if a[k] is not None and b[k] is not None else None for k in
           ("https_share","www_share","nonroot_path_share","query_share")}
    warning=any(diffs[k] is not None and diffs[k]>.2 for k in ("nonroot_path_share","query_share"))
    if snapshot()!=initial:raise ValueError("Phase 12B audit source changed.")
    audit={"phase":"12B-audit","reviewed_execution":initial,"reference":ref,
           "workbook_inspection_sha256":XLSX_SHA,"workbook_sha256":WORKBOOK_SHA,"member_index":MEMBER,
           "sheet_index":0,"url_col":0,"label_col":19,"label_mapping":MAP,"archive":archive,
           "source":prep.SOURCE,"cohorts":cohorts,"attrition":attrition,"reference_coverage":coverage,
           "absolute_class_structure_differences":diffs,"collection_structure_warning":warning,
           "eligible":cohorts[-1]["eligible"],"reason_if_ineligible":"class rows or domain coverage below prespecified minimum" if not cohorts[-1]["eligible"] else None,
           "minimum_class_rows":MIN_ROWS,"minimum_class_domains":MIN_DOMAINS,
           "sample_hash_overlap_available":False,"training_run":False,"predictions_run":False,
           "embedded_urls_visited":False,"raw_rows_exported":False}
    print("4/4 Writing aggregate-only audit.",flush=True)
    tmp.mkdir(parents=True)
    for n,items in (("cohorts",cohorts),("attrition",attrition),("overlap",overlap),("structure_shares",shares),("reference_coverage",coverage)):
        pd.DataFrame(items).to_csv(tmp/(n+".csv"),index=False)
    p11.write_json(tmp/"audit.json",audit)
    p11.write_json(tmp/"manifest.json",{"phase":"12B-audit",**initial,"outputs_sha256":{n:p11.digest(tmp/n) for n in sorted(OUTPUTS)},
         "workbook_inspection_sha256":XLSX_SHA,"eligible":audit["eligible"],"training_run":False,"predictions_run":False})
    finalize(out)
    print(json.dumps({"primary_test":cohorts[-1],"structure_differences":diffs,
         "collection_structure_warning":warning,"eligible":audit["eligible"]},indent=2),flush=True)
    print("Audit SHA-256: "+p11.digest(out/"audit.json"))
    print("STOP after audit. No training or predictions. Preserve all records.")

def finalize(out):
    out=Path(out);tmp=out.with_name(out.name+".partial")
    m=p11.read_json(tmp/"manifest.json");a=p11.read_json(tmp/"audit.json");s=snapshot()
    if (m["phase"]!="12B-audit" or m["workbook_inspection_sha256"]!=XLSX_SHA
        or any(m[k]!=v for k,v in s.items()) or a["reviewed_execution"]!=s
        or a["eligible"]!=m["eligible"] or a["training_run"] or a["predictions_run"]
        or m["training_run"] or m["predictions_run"] or set(p.name for p in tmp.iterdir())!=OUTPUTS|{"manifest.json"}):
        raise ValueError("Phase 12B incomplete audit.")
    p11.check_inventory(tmp,m,OUTPUTS)
    for delay in (0,.5,1,2,4):
        if out.exists():raise FileExistsError
        time.sleep(delay)
        try:tmp.rename(out);return
        except PermissionError:continue
    raise PermissionError

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("verify","audit","finalize"))
    p.add_argument("--archive");p.add_argument("--out",default="results_phase12b_audit")
    p.add_argument("--audit-dir",default="results_phase12a_v11_audit")
    p.add_argument("--screen-dir",default="results_phase12a_v11_screen")
    p.add_argument("--inspection-dir",default="results_phase12b_inspect")
    p.add_argument("--xlsx-dir",default="results_phase12b_xlsx")
    p.add_argument("--phiusiil",default="data/PhiUSIIL_Phishing_URL_Dataset.csv")
    p.add_argument("--phishstorm",default="data/phishstorm/urlset.csv.zip")
    p.add_argument("--urlphish",default="data/urlphish/URL-Phish.csv")
    p.add_argument("--wangchuk",default="data/wangchuk/Phishing URL dataset/dataset2.csv")
    p.add_argument("--data-dir",default="data/phreshphish")
    args=p.parse_args()
    try:
        initial,ref=verify(args)
        print("Phase 12A, addendum and exact workbook-inspection references verified.",flush=True)
        if args.command=="verify":
            print(json.dumps({"pin":initial,"workbook_member":MEMBER,"workbook_sha256":WORKBOOK_SHA,"label_mapping":MAP},indent=2));print("No datasets loaded, fitting or predictions.")
        elif args.command=="finalize":finalize(args.out);print("Verified completed audit; finalized.")
        else:
            if not args.archive:raise ValueError("Phase 12B archive path required.")
            run(args,initial,ref)
    except FileExistsError:
        print("STOPPED: Existing output; preserve it.",file=sys.stderr);return 1
    except Exception as exc:
        msg=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(("Phase 12B","Workbook ","Historical ","Hash changed:","One or more dataset","Original pinned","Prior source")) else type(exc).__name__
        print("STOPPED: "+msg+" Preserve all records and report the stage.",file=sys.stderr);return 1
    return 0

if __name__=="__main__":raise SystemExit(main())
