#!/usr/bin/env python3
"""Check or refresh SHA-384 SRI for all published local script/stylesheets.
No network access; external provider scripts are separately governed by CSP.
"""
import argparse, base64, hashlib, re
from pathlib import Path
from urllib.parse import urlsplit
from validate_public_build import ALLOWED

ROOT = Path(__file__).resolve().parent.parent
# The legacy synthetic preview is served only by GitHub, not the Cloudflare allowlist.
GITHUB_PREVIEW = frozenset(("families/preview/index.html", "families/preview/preview-core.js", "families/preview/preview-ui.js", "families/preview/preview.css"))
PUBLISHED = ALLOWED | GITHUB_PREVIEW
TAG = re.compile(r'<(?:script|link)\b[^>]*>', re.I)
ATTR = re.compile(r'\b([\w-]+)\s*=\s*(["\'])(.*?)\2', re.S)

def rewrite(path, refresh):
    def check(match):
        tag=match.group(0)
        attrs={k.lower():v for k,_,v in ATTR.findall(tag)}
        url=attrs.get('src') if tag.lower().startswith('<script') else attrs.get('href') if attrs.get('rel','').lower()=='stylesheet' else None
        if not url: return tag
        u=urlsplit(url)
        if u.scheme or u.netloc: return tag
        asset=((ROOT / u.path.lstrip('/')) if u.path.startswith('/') else (path.parent / u.path)).resolve()
        if not asset.is_relative_to(ROOT) or asset.relative_to(ROOT).as_posix() not in PUBLISHED or not asset.is_file():
            raise ValueError(f'{path.relative_to(ROOT)}: invalid local resource')
        expected='sha384-'+base64.b64encode(hashlib.sha384(asset.read_bytes()).digest()).decode()
        if attrs.get('integrity')==expected and attrs.get('crossorigin')=='anonymous': return tag
        if not refresh: raise ValueError(f'{path.relative_to(ROOT)}: missing or stale SRI for {asset.relative_to(ROOT)}')
        tag=re.sub(r'\s+(?:integrity|crossorigin)\s*=\s*(["\']).*?\1','',tag,flags=re.I)
        return tag[:-1]+f' integrity="{expected}" crossorigin="anonymous">'
    original=path.read_text(encoding='utf8')
    updated=TAG.sub(check,original)
    if refresh and updated!=original: path.write_text(updated,encoding='utf8')

def verify_lazy_scripts(refresh):
    # Both scripts are fetched only when needed. Verify the same integrity
    # contract as static tags and require an explicit review for new loaders.
    path = ROOT / 'portal.js'
    original = path.read_text(encoding='utf8')
    pattern = re.compile(r"script\.src = '\./([\w./-]+)(?:\?v=\d+)?';\s*script\.integrity = '(sha384-[A-Za-z0-9+/]{64})';\s*script\.crossOrigin = 'anonymous';")
    scripts = list(pattern.finditer(original))
    if sorted(m[1] for m in scripts) != ['lib/qrcode-1.0.0.min.js', 'martyrs/admin.js'] or len(re.findall(r"script\.src\s*=", original)) != len(scripts):
        raise ValueError('Review lazy script inventory and integrity attributes')
    updated = original
    for m in reversed(scripts):
        expected = 'sha384-' + base64.b64encode(hashlib.sha384((ROOT / m[1]).read_bytes()).digest()).decode()
        if m[2] != expected:
            if not refresh:
                raise ValueError('Stale integrity for ' + m[1])
            updated = updated[:m.start(2)] + expected + updated[m.end(2):]
    if updated != original:
        path.write_text(updated, encoding='utf8')

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--refresh',action='store_true'); args=p.parse_args()
    verify_lazy_scripts(args.refresh)
    for name in sorted(PUBLISHED):
        if name.endswith('.html'): rewrite(ROOT/name,args.refresh)
    print('Published local script and stylesheet SRI verified')
