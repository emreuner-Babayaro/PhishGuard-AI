"""Phase 3 feature ablation. All inputs are parsed offline; never fetch URLs."""
import ipaddress
import re

import pandas as pd

from .features import HOST_COLUMNS, host_features, parse, url_features

REPRESENTATIONS = ("full_original", "normalized_full", "host_original", "host_lexical")


def normalized_host(host):
    """IDNA normalization and one spelling for IPs; remove leading www."""
    host = host.lower().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        pass
    while host.startswith("www."):
        host = host[4:]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def longest(pattern, value):
    return max((len(s) for s in re.findall(pattern, value)), default=0)


def lexical_host(host):
    """Host-only features, without learning any vocabulary or using labels."""
    h = normalized_host(host)
    labels = [part for part in h.split(".") if part]
    n = max(len(h), 1)
    return {
        **host_features(h),
        "host_alnum_ratio": sum(c.isalnum() for c in h) / n,
        "host_alpha_ratio": sum(c.isalpha() for c in h) / n,
        "host_unique_ratio": len(set(h)) / n,
        "host_longest_digit_run": longest(r"[0-9]+", h),
        "host_longest_alpha_run": longest(r"[a-z]+", h),
        "host_label_count": len(labels),
        "host_max_label_length": max(map(len, labels), default=0),
        "host_mean_label_length": sum(map(len, labels)) / max(len(labels), 1),
        "host_underscore_count": h.count("_"),
    }


def normalized_full(url):
    """Retain parsed path/query structure; omit scheme and leading www.

    The root slash is treated as equivalent to an empty path, and no
    protocol is inferred for scheme-less inputs. This is a joint ablation,
    not a way to estimate the causal effect of any single feature.
    """
    raw, p, host = parse(url)
    h = normalized_host(host)
    path = "" if p.path == "/" else p.path
    try:
        has_port = int(p.port is not None)
    except ValueError:
        has_port = 1
    # Length/digit/percent counts exclude scheme, userinfo and port values,
    # but keep separate indicators for userinfo/port presence.
    parts = (h, path, p.query, p.fragment)
    lexical = "".join(parts)
    return {
        **host_features(h),
        "content_length": sum(map(len, parts)),
        "path_length": len(path),
        "path_depth": len([s for s in path.split("/") if s]),
        "query_length": len(p.query),
        "params": len([s for s in p.query.split("&") if s]),
        "digits": sum(c.isdigit() for c in lexical),
        "percent": lexical.count("%"),
        "has_at": int("@" in p.netloc),
        "has_port": has_port,
    }


def feature_sets(urls):
    vals = list(urls)
    full = pd.DataFrame([url_features(u) for u in vals])
    normal = pd.DataFrame([normalized_full(u) for u in vals])
    lexical = pd.DataFrame([lexical_host(parse(u)[2]) for u in vals])
    return {"full_original": full, "normalized_full": normal,
            "host_original": full.loc[:, HOST_COLUMNS].copy(), "host_lexical": lexical}
