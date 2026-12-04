from bs4 import BeautifulSoup
import re
from urllib.parse import urlparse, urljoin

UA = "Mozilla/5.0 (compatible; PhishDetector/1.0; +https://example.com/bot)"

SUSPICIOUS_TOKENS = {"login", "secure", "verify", "account", "update", "confirm", "signin", "pay", "bank", "invoice", "wallet"}
SUSPICIOUS_JS_PATTERNS = [r"\beval\s*\(", r"\bdocument\.write\b", r"atob\s*\(", r"unescape\s*\("]

def fetch_html(url, timeout=6.0, allow_redirects=True):
    try:
        import requests
        headers = {"User-Agent": "Mozilla/5.0 (compatible; PhishDetector/1.0)"}
        r = requests.get(url, headers=headers, timeout=timeout, allow_redirects=allow_redirects, verify=False)
        return (r.url, r.status_code, r.text or "")
    except Exception:
        return (url, -1, "")


def extract_html_features(html, base_url):
    """
    Given HTML string and the requested URL (base_url), return a dict of HTML features.
    This is a pure function (no network).
    """
    feats = {}
    if not html:
        feats.update({
            "html_fetch_success": 0,
            "http_status": -1,
            "form_count": 0,
            "has_password_input": 0,
            "script_count": 0,
            "suspicious_js_count": 0,
            "iframe_count": 0,
            "hidden_inputs": 0,
            "external_script_domains": 0,
            "external_link_count": 0,
            "unique_external_domains": 0,
            "favicon_mismatch": 0,
            "title_suspicious": 0,
            "text_suspicious_count": 0,
            "base64_images": 0,
            "inline_styles": 0,
        })
        return feats

    try:
        soup = BeautifulSoup(html, "html.parser", from_encoding="utf-8")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    # forms
    forms = soup.find_all("form")
    feats["form_count"] = len(forms)

    has_pwd = 0
    hidden_inputs = 0
    for f in forms:
        inputs = f.find_all("input")
        for inp in inputs:
            t = (inp.get("type") or "").lower()
            if t == "password":
                has_pwd += 1
            if t in ("hidden",):
                hidden_inputs += 1
    feats["has_password_input"] = int(has_pwd)
    feats["hidden_inputs"] = int(hidden_inputs)

    # scripts and suspicious js
    scripts = soup.find_all("script")
    feats["script_count"] = len(scripts)
    js_susp = 0
    for s in scripts:
        src = s.get("src") or ""
        inline = ""
        try:
            inline = s.string or ""
        except Exception:
            inline = ""
        hay = src + " " + inline
        for pat in SUSPICIOUS_JS_PATTERNS:
            if re.search(pat, hay, re.IGNORECASE):
                js_susp += 1
    feats["suspicious_js_count"] = int(js_susp)

    # iframes
    iframes = soup.find_all("iframe")
    feats["iframe_count"] = len(iframes)

    # external script domains
    ext_script_domains = set()
    base_host = urlparse(base_url).netloc.lower() if base_url else ""
    for s in scripts:
        src = s.get("src")
        if src:
            try:
                parsed = urlparse(urljoin(base_url, src))
                hostname = parsed.netloc.lower()
                if hostname and hostname not in (base_host, ""):
                    ext_script_domains.add(hostname)
            except Exception:
                pass
    feats["external_script_domains"] = len(ext_script_domains)

    # external links and unique domains
    links = soup.find_all("a", href=True)
    ext_links = 0
    ext_domains = set()
    for a in links:
        href = a.get("href")
        try:
            parsed = urlparse(urljoin(base_url, href))
            host = parsed.netloc.lower()
            if host and host != base_host:
                ext_links += 1
                ext_domains.add(host)
        except Exception:
            pass
    feats["external_link_count"] = ext_links
    feats["unique_external_domains"] = len(ext_domains)

    # title suspicious tokens
    title = ""
    try:
        title = (soup.title.string or "") if soup.title and soup.title.string else ""
    except Exception:
        title = ""
    title_susp = 0
    for tok in SUSPICIOUS_TOKENS:
        if tok in title.lower():
            title_susp += 1
    feats["title_suspicious"] = int(title_susp > 0)

    # text suspicious count (first 2000 chars)
    text = soup.get_text(separator=" ", strip=True)[:2000].lower()
    text_susp = sum(1 for tok in SUSPICIOUS_TOKENS if tok in text)
    feats["text_suspicious_count"] = int(text_susp)

    # favicon mismatch heuristic
    favicon = None
    icon = soup.find("link", rel=re.compile("icon", re.I))
    if icon and icon.get("href"):
        favicon = urljoin(base_url, icon.get("href"))
    fav_mismatch = 0
    if favicon:
        try:
            if urlparse(favicon).netloc.lower() != base_host:
                fav_mismatch = 1
        except Exception:
            fav_mismatch = 0
    feats["favicon_mismatch"] = fav_mismatch

    # base64 images
    base64_imgs = 0
    imgs = soup.find_all("img", src=True)
    for im in imgs:
        if (im.get("src") or "").startswith("data:"):
            base64_imgs += 1
    feats["base64_images"] = base64_imgs

    # inline styles count
    inline_styles = 0
    for tag in soup.find_all(True):
        if tag.get("style"):
            inline_styles += 1
    feats["inline_styles"] = inline_styles

    # normalize types
    for k, v in list(feats.items()):
        if isinstance(v, bool):
            feats[k] = int(v)
        elif v is None:
            feats[k] = 0

    feats["html_fetch_success"] = 1
    feats["http_status"] = 200

    return feats