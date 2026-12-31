"""Phase 12B preparation: verify selection and inspect the pinned archive offline."""
import argparse
import csv
import hashlib
import json
import re
import sys
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath

import pandas as pd

from . import phase12a_v11 as v
from . import phase11 as p11

ROOT=Path(__file__).resolve().parents[1]
PROTOCOL=ROOT/"docs"/"PROTOCOL_PHASE12B_PREP.md"
PIN=ROOT/"docs"/"PHASE12B_PREP_PIN.json"
ADDENDUM=ROOT/"docs"/"PHASE12B_PRE_SCREENING_ADDENDUM.md"
ADDENDUM_SHA="daf912f3721dba5328fdfadcb74473962ad15be83d680b18aee7309ecbaf3665"
AUDIT_MANIFEST_SHA="048cb2d104f0f452427c31df7c14d9ce69f453e453ddd246c8e1b97759361757"
AUDIT_SHA="e8006d0b3b9f93213d571708a3e5022c5b2afe3a7488b9a34b3036f3c8538d22"
SCREEN_MANIFEST_SHA="b825751132fb8ff0b9e1e142b026d670625438d4e7d7a90354160e97fd6d22c5"
WINNER="host_hybrid_lr"
BASELINE="host_rf"
SOURCE={"doi":"10.5281/zenodo.21379702","version":"1.0","release_date":"2026-07-15",
        "archive_name":"Phishing dataset.zip","archive_md5":"85937228498c1efffb2ee497389482a2",
        "published_rows":60000,"published_phishing":31641,"published_benign":28359,
        "license":"CC BY 4.0","url":"https://zenodo.org/records/21379702"}
URL_HEADER={"url","urls","websiteurl","weburl","webpageurl","link","address","website",
            "uri","fullurl","originalurl","pageurl","domain","hostname","urladdress","siteurl"}
LABEL_HEADER={"label","labels","class","classlabel","target","y","status","type","category",
              "isphishing","phishing","result","urltype","websiteclass","groundtruth","urllabel"}
# Only these known identifiers (not arbitrary cells, filenames, URL or domain strings)
# are eligible for output. Unknown headers are represented solely by their index.
FEATURE_HEADER={"urllength","length","domainlength","hostlength","hostname_length","pathlength",
                "querylength","entropy","urlentropy","dots","dotcount","numdots","https","httpsflag",
                "hasipaddress","isip","subdomaincount","numsubdomains","tld","tldlength",
                "digits","numberofdigits","numdigits","token_count","tokencount","query_param_count",
                "queryparamcount","network","redirect","date","timestamp","source","id"}
MAX_HEADER_BYTES=128*1024
MAX_CSV_MEMBERS=300

def snapshot():
    pin=p11.read_json(PIN)
    value={"code_sha256":p11.digest(__file__),"protocol_sha256":p11.digest(PROTOCOL),
           "pin_sha256":p11.digest(PIN)}
    if pin!={"phase":"12B-prep","code_sha256":value["code_sha256"],
             "protocol_sha256":value["protocol_sha256"],"addendum_sha256":ADDENDUM_SHA,
             "audit_manifest_sha256":AUDIT_MANIFEST_SHA,"screen_manifest_sha256":SCREEN_MANIFEST_SHA,
             "source":SOURCE,"winner":WINNER,"baseline":BASELINE}:
        raise ValueError("Phase 12B preparation pin differs.")
    if v.snapshot()!={
        "code_sha256":"10b382f17ceb61cca1102175da432b4b29299f27cbf84ce94df05b485acb9c1f",
        "protocol_sha256":"026e68a7877dadb1efe35a8c86f3500ce8b5888cf3e1fd0e886b4b62759a7bb0",
        "pin_sha256":"bc9232541511cb66d8b9d641caabfcf1a950591b92985f6ac3f2ac488e5d3135"}:
        raise ValueError("Phase 12A v1.1 source pin differs.")
    p11.check_hash(ADDENDUM,ADDENDUM_SHA)
    return value

def verify_reference(audit_dir,screen_dir):
    audit_dir,screen_dir=Path(audit_dir),Path(screen_dir)
    p11.check_hash(audit_dir/"manifest.json",AUDIT_MANIFEST_SHA)
    p11.check_hash(screen_dir/"manifest.json",SCREEN_MANIFEST_SHA)
    p11.check_hash(audit_dir/"audit.json",AUDIT_SHA)
    audit_m=p11.read_json(audit_dir/"manifest.json")
    screen_m=p11.read_json(screen_dir/"manifest.json")
    p11.check_inventory(audit_dir,audit_m,v.AUDIT_FILES)
    p11.check_inventory(screen_dir,screen_m,v.SCREEN_FILES)
    audit=p11.read_json(audit_dir/"audit.json")
    result=p11.read_json(screen_dir/"primary_result.json")
    freeze=p11.read_json(screen_dir/"freeze_before_selection.json")
    if (not audit["eligible"] or audit["training_run"] or audit["predictions_run"]
            or audit["cohorts"]!=screen_m["cohorts"] or screen_m["cohorts"]!=freeze["partition"]
            or screen_m["audit_sha256"]!=AUDIT_SHA or freeze["audit_sha256"]!=AUDIT_SHA
            or screen_m["freeze_sha256"]!=p11.digest(screen_dir/"freeze_before_selection.json")
            or screen_m["historical_tests_scored"] or screen_m["test_predictions_run"]
            or not screen_m["ranking_thresholds_not_operating"] or screen_m["october_used_for_selection"]
            or result["independent_new_test"] or result["ranking_threshold_is_operating_threshold"]
            or result["provisional_candidate"]!=WINNER or result["baseline"]!=BASELINE):
        raise ValueError("Phase 12A reference semantics differ.")
    # Exact replay of the fixed selection rule on aggregate metrics only.
    rows=pd.read_csv(screen_dir/"selection_metrics.csv",float_precision="round_trip")
    replay,comparison=v.choose(rows)
    if replay["provisional_candidate"]!=WINNER or any(result[k]!=val for k,val in replay.items()):
        raise ValueError("Phase 12A selection rule replay differs.")
    recorded=pd.read_csv(screen_dir/"candidate_comparison.csv",float_precision="round_trip")
    if recorded.to_dict("records")!=comparison:
        raise ValueError("Phase 12A candidate comparison differs.")
    transfer=rows.loc[rows.policy=="calibrated_cap"].set_index("candidate")
    if set(transfer.index)!=set(v.CANDIDATES) or not transfer.index.is_unique:
        raise ValueError("Phase 12A transfer inventory differs.")
    for candidate in v.CANDIDATES:
        if float(transfer.loc[candidate,"threshold"])!=freeze["operating_thresholds"][candidate]["calibrated_cap"]:
            raise ValueError("Phase 12A transfer threshold differs.")
    return {"winner":WINNER,"baseline":BASELINE,"audit_sha256":AUDIT_SHA,
            "audit_manifest_sha256":AUDIT_MANIFEST_SHA,"screen_manifest_sha256":SCREEN_MANIFEST_SHA,
            "addendum_sha256":ADDENDUM_SHA,
            "ranking_recall":float(replay["candidate_comparison"][-1]["ranking_url_recall"]),
            "transfer_recall":float(transfer.loc[WINNER,"recall"]),"transfer_fpr":float(transfer.loc[WINNER,"fpr"]),
            "previous_selection_only":True}

def hash_archive(path,expected_md5=SOURCE["archive_md5"]):
    """Streaming one-pass MD5 (publisher identity) and SHA-256 (future pin)."""
    path=Path(path)
    md5=hashlib.md5(usedforsecurity=False);sha=hashlib.sha256();n=0
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(8*1024*1024),b""):
            md5.update(chunk);sha.update(chunk);n+=len(chunk)
    if n!=path.stat().st_size or md5.hexdigest()!=expected_md5:
        raise ValueError("Archive MD5 differs from pinned Zenodo version 1.0.")
    return {"archive_md5":md5.hexdigest(),"archive_sha256":sha.hexdigest(),"archive_bytes":n}

def normalize_header(token):
    key=re.sub(r"[^a-z0-9]","",token.strip().lower())
    # Compare to known names only. Never return raw header cells.
    if key in URL_HEADER:return "url_candidate",key
    if key in LABEL_HEADER:return "label_candidate",key
    if key in {re.sub(r"[^a-z0-9]","",x) for x in FEATURE_HEADER}:return "feature_identifier",key
    return "unrecognized",None

def inspect_header(z,info):
    """Read only one bounded physical header line as inert text. No data values emitted."""
    if info.flag_bits&1:return {"header_status":"encrypted"}
    try:
        with z.open(info) as f:raw=f.readline(MAX_HEADER_BYTES+1)
        if len(raw)>MAX_HEADER_BYTES:return {"header_status":"header_limit"}
        if not raw:return {"header_status":"empty"}
        if b"\x00" in raw:return {"header_status":"unsupported_encoding"}
        text=raw.decode("utf-8-sig",errors="strict")
        choices=[]
        for delim,name in ((",","comma"),("\t","tab"),(";","semicolon"),("|","pipe")):
            try:
                fields=next(csv.reader([text],delimiter=delim,strict=True))
            except (csv.Error,StopIteration):
                continue
            normalized=[normalize_header(x) for x in fields]
            identified=sum(t!="unrecognized" for t,_ in normalized)
            if len(fields)>1 and identified:
                choices.append((identified,len(fields),name,normalized))
        if not choices:return {"header_status":"no_recognized_tabular_header"}
        # Prefer most recognized identifiers, then fewer anonymous fields; ties
        # remain ambiguous instead of selecting a potentially wrong delimiter.
        top=max((n,n-count) for n,count,_,_ in choices)
        best=[x for x in choices if (x[0],x[0]-x[1])==top]
        if len(best)!=1:return {"header_status":"ambiguous_delimiter"}
        _,count,name,normalized=best[0]
        return {"header_status":"recognized_identifiers_only","delimiter":name,
                "column_count":count,"identified_columns":[
                    {"index":i,"kind":kind,"normalized_identifier":key}
                    for i,(kind,key) in enumerate(normalized) if key is not None],
                "url_candidate_indices":[i for i,(k,_) in enumerate(normalized) if k=="url_candidate"],
                "label_candidate_indices":[i for i,(k,_) in enumerate(normalized) if k=="label_candidate"]}
    except (UnicodeError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
        return {"header_status":"unreadable"}

def archive_inventory(path):
    """No extraction or traversal; list only aggregate extensions and table indices."""
    allowed={".csv",".tsv",".txt",".xlsx",".xls",".parquet",".json",".jsonl",".png",".jpg",
             ".jpeg",".webp",".zip",".html",".htm",".pdf",".md",".docx"}
    def ext(info):
        suffix=PurePosixPath(info.filename.replace("\\","/")).suffix.lower()
        return suffix if suffix in allowed else "other"
    with zipfile.ZipFile(path) as z:
        members=z.infolist()
        files=[(i,m) for i,m in enumerate(members) if not m.is_dir()]
        counts=Counter(ext(m) for _,m in files)
        tabular=[(i,m) for i,m in files if ext(m) in {".csv",".tsv",".xlsx",".xls",".parquet"}]
        if len(tabular)>MAX_CSV_MEMBERS:
            return {"archive_members":len(members),"file_members":len(files),
                    "extension_counts":dict(sorted(counts.items())),
                    "tabular_members":len(tabular),"table_inventory":[],"inventory_limit_exceeded":True}
        tables=[]
        for i,m in tabular:
            item={"member_index":i,"extension":ext(m),"uncompressed_bytes":m.file_size,
                  "compressed_bytes":m.compress_size,"crc32":f"{m.CRC:08x}"}
            if ext(m) in (".csv",".tsv"):item.update(inspect_header(z,m))
            else:item["header_status"]="format_requires_separate_review"
            tables.append(item)
        return {"archive_members":len(members),"file_members":len(files),
                "extension_counts":dict(sorted(counts.items())),
                "tabular_members":len(tabular),"table_inventory":tables,"inventory_limit_exceeded":False}

def inspect_archive(path,out,ref,initial):
    dest=Path(out);tmp=dest.with_name(dest.name+".partial")
    if dest.exists() or tmp.exists():raise FileExistsError
    print("Checking exact version 1.0 archive MD5 and SHA-256 (large file)...",flush=True)
    identity=hash_archive(path)
    report={"phase":"12B-prep","reviewed_execution":initial,"source":SOURCE,"reference":ref,
            **identity,**archive_inventory(path),"raw_rows_printed":False,"labels_inferred":False,
            "archive_extracted":False,"embedded_urls_visited":False,"training_run":False,
            "predictions_run":False,"external_cohort_audited":False}
    if snapshot()!=initial:raise ValueError("Phase 12B preparation source changed.")
    tmp.mkdir(parents=True)
    p11.write_json(tmp/"inspection.json",report)
    p11.write_json(tmp/"manifest.json",{"phase":"12B-prep","outputs_sha256":{
        "inspection.json":p11.digest(tmp/"inspection.json")},"archive_sha256":identity["archive_sha256"],
        "screen_manifest_sha256":SCREEN_MANIFEST_SHA,"addendum_sha256":ADDENDUM_SHA,**initial})
    tmp.rename(dest)
    print(json.dumps(report,indent=2),flush=True)
    print("Inspection SHA-256: "+p11.digest(dest/"inspection.json"),flush=True)
    print("STOP after inspection: no label mapping, overlap audit, fitting or external scoring.",flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("verify","inspect"))
    parser.add_argument("--audit-dir",default="results_phase12a_v11_audit")
    parser.add_argument("--screen-dir",default="results_phase12a_v11_screen")
    parser.add_argument("--archive")
    parser.add_argument("--out",default="results_phase12b_inspect")
    args=parser.parse_args()
    try:
        initial=snapshot()
        ref=verify_reference(args.audit_dir,args.screen_dir)
        print("Phase 12A selection, aggregate files, pin and pre-screening addendum verified.",flush=True)
        if args.command=="verify":
            print(json.dumps({"prep_pin":initial,"reference":ref,"source":SOURCE},indent=2))
            print("No external dataset loaded, training or predictions.");return 0
        if not args.archive:raise ValueError("Archive path is required.")
        inspect_archive(args.archive,args.out,ref,initial)
    except FileExistsError:
        print("STOPPED: Output exists; preserve it.",file=sys.stderr);return 1
    except Exception as exc:
        allowed=("Phase 12","Archive MD5 differs","Archive path is required","Hash changed:")
        message=str(exc) if isinstance(exc,ValueError) and str(exc).startswith(allowed) else type(exc).__name__
        print("STOPPED: "+message+" Preserve previous results.",file=sys.stderr);return 1
    return 0

if __name__=="__main__":raise SystemExit(main())
