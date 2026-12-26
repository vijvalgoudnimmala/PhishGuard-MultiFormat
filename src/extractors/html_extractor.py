import math
import re
from urllib.parse import urlparse
from bs4 import BeautifulSoup

def _text_entropy(text: str) -> float:
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)

def extract_html_features(file_path: str, page_host: str = "") -> dict:
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        html = f.read()

    soup = BeautifulSoup(html, "html.parser")
    tags = soup.find_all(True)
    visible_text = soup.get_text(" ", strip=False)

    vis_ws = sum(c.isspace() for c in visible_text)
    vis_non_ws = max(len(visible_text) - vis_ws, 1)
    raw_ws = sum(c.isspace() for c in html)
    raw_non_ws = max(len(html) - raw_ws, 1)

    scripts = soup.find_all("script")
    inline_scripts = [s.get_text() for s in scripts if not s.get("src")]
    script_entropies = [_text_entropy(code) for code in inline_scripts if code.strip()]
    total_script_chars = sum(len(s.get_text()) for s in scripts)

    urls = []
    internal_links = 0
    external_links = 0
    for tag in soup.find_all(["a", "form", "iframe", "link"]):
        href = tag.get("href") or tag.get("action") or tag.get("src") or ""
        href = href.strip()
        if not href:
            continue
        urls.append(href)
        parsed = urlparse(href)
        if not parsed.netloc or (page_host and parsed.netloc.lower() == page_host.lower()):
            internal_links += 1
        else:
            external_links += 1

    all_urls_str = " ".join(urls)
    url_punct = len(re.findall(r"[\/\-=?&:._]", all_urls_str))
    url_digits = sum(c.isdigit() for c in all_urls_str)

    return {
        "url_punct_char_count": url_punct,
        "tag_count": len(tags),
        "whitespace_ratio": round(vis_ws / vis_non_ws, 5),
        "entropy": round(_text_entropy(html[:30000]), 5),
        "form_count": len(soup.find_all("form")),
        "embedded_js_count": len(inline_scripts),
        "html_whitespace_ratio": round(raw_ws / raw_non_ws, 5),
        "script_entropy": round(sum(script_entropies) / max(len(script_entropies), 1), 5),
        "min_link_length": min((len(u) for u in urls), default=0),
        "external_link_count": external_links,
        "total_script_characters": total_script_chars,
        "internal_link_count": internal_links,
        "url_digit_count": url_digits,
    }
