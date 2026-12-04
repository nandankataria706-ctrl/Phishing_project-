# features.py
# Combines URL lexical features and html_features.py's HTML DOM features.

from urllib.parse import urlparse, parse_qsl
import math, re
from html_features import fetch_html, extract_html_features

_non_alnum = re.compile(r"[\W_]+")
SUSPICIOUS = {"login","secure","verify","account","update","confirm","signin","pay","bank","invoice","wallet"}
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","adf.ly","cutt.ly","shorturl.at"}
_ipv4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

def _is_ipv4(h):
    return bool(_ipv4.match(h or ""))

def _entropy(s):
    if not s: return 0.0
    freq={}
    for ch in s: freq[ch]=freq.get(ch,0)+1
    n=len(s)
    return -sum((c/n)*math.log2(c/n) for c in freq.values())

def _count_tokens(host, path):
    toks = [t.lower() for t in re.split(_non_alnum, (host or "") + " " + (path or "")) if t]
    return sum(t in SUSPICIOUS for t in toks)

def extract_url_features(raw_url: str):
    # normalize
    url = (raw_url or "").strip()
    if not url:
        return {}
    if not url.startswith(("http://","https://")):
        url = "http://" + url

    p = urlparse(url)
    scheme = p.scheme.lower()
    host = (p.netloc or "").lower()
    path = p.path or ""
    query = p.query or ""
    frag = p.fragment or ""

    feats = {}
    feats.update({
        "length_url": len(url),
        "qty_dot_url": url.count("."),
        "qty_hyphen_url": url.count("-"),
        "qty_underline_url": url.count("_"),
        "qty_slash_url": url.count("/"),
        "qty_questionmark_url": url.count("?"),
        "qty_equal_url": url.count("="),
        "qty_at_url": url.count("@"),
        "qty_and_url": url.count("&"),
        "qty_exclamation_url": url.count("!"),
        "qty_space_url": url.count(" "),
        "qty_tilde_url": url.count("~"),
        "qty_comma_url": url.count(","),
        "qty_plus_url": url.count("+"),
        "qty_asterisk_url": url.count("*"),
        "qty_hashtag_url": url.count("#"),
        "qty_dollar_url": url.count("$"),
        "qty_percent_url": url.count("%"),
        "qty_tld_url": len(host.split(".")[-1]) if host else 0,
        "domain_length": len(host),
        "qty_dot_domain": host.count("."),
        "qty_hyphen_domain": host.count("-"),
        "qty_underline_domain": host.count("_"),
        "qty_vowels_domain": sum(1 for ch in host if ch in "aeiou"),
        "domain_in_ip": 1 if _is_ipv4(host) else 0,
        "directory_length": len(path),
        "file_length": len(path.split("/")[-1]) if "/" in path else 0,
        "params_length": len(parse_qsl(query, keep_blank_values=True)),
        "email_in_url": 1 if "@" in url else 0,
        "url_shortened": 1 if host in SHORTENERS else 0,
        "suspicious_tokens": _count_tokens(host, path),
        "domain_entropy": _entropy(host),
        "path_entropy": _entropy(path),
    })
    return url, feats

def extract_features_live(url: str):
    """
    Combines URL lexical features and HTML features (fetched live).
    Returns dict with all features.
    """
    base_url, url_feats = extract_url_features(url)
    # fetch HTML (best-effort)
    final_url, status, html = fetch_html(base_url, timeout=6.0)
    html_feats = extract_html_features(html, final_url)
    # add http status and fetch marker
    html_feats["http_status"] = status
    html_feats["html_fetch_success"] = 1 if status >= 0 and status < 400 and html else 0

    # merge (url features first, then html)
    combined = {**url_feats, **html_feats}
    return combined