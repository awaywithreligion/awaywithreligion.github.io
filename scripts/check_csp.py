#!/usr/bin/env python3
"""Fail the build if the generated site would break or weaken its Content-Security-Policy.

Checks every HTML page in the output directory (default: public/):
  * a CSP <meta> tag is present and comes before the first <script>;
  * every inline <script> / <style> block matches a hash allowed by that page's CSP;
  * no page loads scripts or stylesheets from another origin;
  * no Hugo generator tag leaks the build version.
On failure it prints the hashes to put in data/csp.toml. Standard library only.
"""
import base64
import hashlib
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "public")
pages = sorted(root.rglob("*.html"))
if not pages:
    sys.exit(f"check_csp: no HTML files found in {root}/")

CSP_RE = re.compile(r'<meta\s+http-equiv="?Content-Security-Policy"?\s+content="([^"]+)"', re.I)
BLOCK_RE = re.compile(r"<(script|style)(\s[^>]*)?>(.*?)</\1>", re.S | re.I)
TAG_RE = re.compile(r"<(script|link)\b([^>]*)>", re.I)
ATTR_RE = re.compile(r'([\w-]+)=(?:"([^"]*)"|([^\s>]+))')
SITE_HOST = "awaywithreligion.com"


def foreign_resources(html: str):
    """Yield script/stylesheet URLs that point at a host other than SITE_HOST."""
    for tag, raw in TAG_RE.findall(html):
        attrs = {k.lower(): (a or b) for k, a, b in ATTR_RE.findall(raw)}
        url = attrs.get("src") if tag.lower() == "script" else None
        if tag.lower() == "link" and re.search(r"stylesheet|preload|modulepreload", attrs.get("rel", "")):
            url = attrs.get("href")
        m = re.match(r"(?:https?:)?//([^/:]+)", url or "", re.I)
        if m and m.group(1).lower() != SITE_HOST:
            yield url


def sha256(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


problems, missing = [], {"script": set(), "style": set()}
checked = 0
for page in pages:
    html = page.read_text(encoding="utf-8")
    rel = page.relative_to(root)
    if 'http-equiv="refresh"' in html or "http-equiv=refresh" in html:
        continue  # alias redirect stubs: no scripts, nothing to protect
    checked += 1
    csp = CSP_RE.search(html)
    if not csp:
        problems.append(f"{rel}: no Content-Security-Policy meta tag")
        continue
    first_script = html.lower().find("<script")
    if first_script != -1 and first_script < csp.start():
        problems.append(f"{rel}: CSP meta tag appears after the first <script>")
    directives = {d.split()[0]: set(d.split()[1:]) for d in csp.group(1).split(";") if d.strip()}
    if "'unsafe-inline'" in directives.get("script-src", set()):
        problems.append(f"{rel}: script-src allows 'unsafe-inline'")
    for kind, attrs, body in BLOCK_RE.findall(html):
        kind = kind.lower()
        if kind == "script" and ("src=" in attrs or "ld+json" in attrs):
            continue  # external same-origin file (SRI-protected) or JSON-LD data block
        digest = sha256(body)
        if digest not in directives.get(f"{kind}-src", set()):
            missing[kind].add(digest)
            problems.append(f"{rel}: inline <{kind}> not allowed by CSP ({digest})")
    for url in foreign_resources(html):
        problems.append(f"{rel}: loads a script or stylesheet from another origin: {url}")
    if re.search(r'name="?generator"?', html, re.I):
        problems.append(f"{rel}: generator meta tag present")

if problems:
    print("check_csp: FAILED\n  " + "\n  ".join(sorted(set(problems))[:50]))
    for kind in ("script", "style"):
        if missing[kind]:
            print(f"\nAdd to {kind}Hashes in data/csp.toml (after reviewing the inline code!):")
            for h in sorted(missing[kind]):
                print(f"  {h.strip(chr(39))!r},")
    sys.exit(1)
print(f"check_csp: OK ({checked} pages checked)")
