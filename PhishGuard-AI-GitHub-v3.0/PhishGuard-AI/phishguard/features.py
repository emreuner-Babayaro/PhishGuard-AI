"""Features computed from the URL string only. Nothing here touches the network."""
import ipaddress, math, re
from collections import Counter
from urllib.parse import urlsplit
import pandas as pd
import tldextract

# Bundled Public Suffix List snapshot only (no download).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)

def has_scheme(url):
    return bool(_SCHEME.match(url))

def parse(url):
    url = str(url).strip()
    try:
        p = urlsplit(url if has_scheme(url) else "http://" + url.removeprefix("//"))
        host = (p.hostname or "").rstrip(".")
    except ValueError:  # malformed, e.g. unbalanced IPv6 bracket
        p, host = urlsplit(""), ""
    return url, p, host

def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def domain_group(url):
    _, _, host = parse(url)
    if not host or is_ip(host):
        return str(ipaddress.ip_address(host)) if host else str(url).strip()
    try:  # one spelling for Unicode and punycode forms of a domain
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        pass
    return _EXTRACT(host).top_domain_under_public_suffix or host

def entropy(s):
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values()) if s else 0.0

def host_features(host):
    h = host.removeprefix("www.")
    ip = is_ip(h)
    sub = "" if ip else _EXTRACT(h).subdomain
    return {"host_length": len(h), "host_dots": h.count("."), "host_hyphens": h.count("-"),
            "host_digit_ratio": sum(c.isdigit() for c in h) / max(len(h), 1),
            "subdomains": len(sub.split(".")) if sub else 0, "host_entropy": entropy(h),
            "is_ip": int(ip), "punycode": int("xn--" in h)}

def url_features(url):
    url, p, host = parse(url)
    try:
        port = p.port
    except ValueError:
        port = -1
    return {**host_features(host), "url_length": len(url), "path_length": len(p.path),
            "path_depth": len([x for x in p.path.split("/") if x]), "query_length": len(p.query),
            "params": len([x for x in p.query.split("&") if x]), "digits": sum(c.isdigit() for c in url),
            "percent": url.count("%"), "has_at": int("@" in p.netloc),
            "has_port": int(port is not None), "is_https": int(url.lower().startswith("https://"))}

HOST_COLUMNS = list(host_features("example.com"))

def featurize(urls):
    return pd.DataFrame([url_features(u) for u in urls])
