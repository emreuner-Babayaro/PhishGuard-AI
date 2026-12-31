"""Loading, schema validation, deduplication and artifact audit."""
import pandas as pd
from .features import has_scheme, parse

def canonical(url):
    raw, p, host = parse(url)
    if not host:
        return raw
    scheme = p.scheme.lower() if has_scheme(raw) else ""
    userinfo = p.netloc.rpartition("@")[0]
    netloc = (userinfo + "@" if userinfo else "") + p.netloc.rpartition("@")[2].lower()
    return f"{scheme}://{netloc}{'' if p.path == '/' else p.path}?{p.query}#{p.fragment}"

def validate(df):
    """Return (clean frame with url, y [1 = phishing], report)."""
    missing = {"URL", "label"} - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")
    d = df[["URL", "label"]].dropna()
    d = d[d.URL.astype(str).str.strip() != ""]
    if set(d.label.unique()) != {0, 1}:
        raise ValueError("Expected both labels 0 (phishing) and 1 (legitimate), and no others")
    d = pd.DataFrame({"url": d.URL.astype(str).str.strip(), "y": (d.label == 0).astype(int)})
    d["key"] = d.url.map(canonical)
    conflicting = d.groupby("key").y.transform("nunique") > 1
    clean = d[~conflicting].drop_duplicates("key").reset_index(drop=True)
    report = {"raw_rows": len(df), "dropped_missing_or_empty": len(df) - len(d),
              "conflicting_label_rows": int(conflicting.sum()),
              "duplicate_rows_removed": int((~conflicting).sum()) - len(clean),
              "clean_rows": len(clean), "rows_without_hostname": int(clean.url.map(lambda u: not parse(u)[2]).sum()), "phishing": int(clean.y.sum()),
              "legitimate": int((clean.y == 0).sum())}
    return clean, report

def artifact_audit(clean):
    """Share of each class with traits that may reflect how data was collected."""
    parts = clean.url.map(parse)
    t = pd.DataFrame({"y": clean.y,
        "https": clean.url.str.lower().str.startswith("https://"),
        "www": parts.map(lambda x: x[2].startswith("www.")),
        "has_path": parts.map(lambda x: x[1].path not in ("", "/"))})
    return t.groupby("y").mean().rename(index={0: "legitimate", 1: "phishing"})
