"""Exact allowlist for published files; refuses stale output and symlinks."""
import argparse
import json
from html.parser import HTMLParser
from pathlib import Path

ALLOWED = frozenset("""
index.html admin-export-pin.js cloudflare-2027.js cloudflare-2027.css atomic-guard.js portal.js runtime.js footer.js portal.css icon.svg app-icon-192.png app-icon-512.png favicon.png barham-emblem.webp
manifest.webmanifest sw.js security-config.js captcha.js _headers robots.txt sitemap.xml
public.css 404.html route-entry.js news/index.html verify/index.html about/index.html history/index.html membership/index.html
en/index.html en/history/index.html en/membership/index.html
genealogy/index.html genealogy/tree.css genealogy/tree.js genealogy/explorer.js genealogy/gaza.json
martyrs/index.html martyrs/memorial.css martyrs/memorial.js martyrs/admin.js
martyrs/Barham_Martyrs_Register.html trust/index.html .well-known/security.txt security.txt
families/index.html families/registry-identity.js families/royal-family.css families/admin/index.html families/admin/identity.html families/admin/admin-live.js families/admin/admin-relief.css families/admin/report-xlsx.js
lib/supabase-2.119.2.js lib/qrcode-1.0.0.min.js lib/supabase-LICENSE.txt lib/qrcode-LICENSE.txt
fonts/royal.css
fonts/amiri-400-arabic.woff2 fonts/amiri-400-latin.woff2 fonts/amiri-700-arabic.woff2 fonts/amiri-700-latin.woff2 fonts/plex-arabic-400-arabic.woff2 fonts/plex-arabic-400-latin.woff2 fonts/plex-arabic-600-arabic.woff2 fonts/plex-arabic-600-latin.woff2 fonts/plex-arabic-700-arabic.woff2 fonts/plex-arabic-700-latin.woff2
fonts/amiri-OFL.txt fonts/plex-OFL.txt
""".split())

def public_paths():
    """The single route allowlist shared by both Cloudflare edge runtimes."""
    paths = set()
    for name in ALLOWED - {'_headers'}:
        paths.add('/' + name)
        if name == 'index.html':
            paths.add('/')
        elif name.endswith('/index.html'):
            directory = '/' + name[:-len('/index.html')]
            paths.update((directory, directory + '/'))
        elif name.endswith('.html'):
            paths.add('/' + name[:-5])
    return sorted(paths)

class GenealogyPublication(HTMLParser):
    def __init__(self):
        super().__init__()
        self.nodes=[]
        self.suspicious=False
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if "data-node" in a or "data-name" in a or "data-search" in a:
            self.nodes.append((tag,a.get("data-node"),a.get("data-name"),a.get("data-generation"),a.get("data-search")))
        if tag == "script" and a.get("type") == "application/json":
            self.suspicious=True

def validate_genealogy(root):
    # During the consent and age review, do not allow record-bearing public assets.
    data=json.loads((root/"genealogy/gaza.json").read_text(encoding="utf-8"))
    expected={"publicationStatus":"privacy-review","personCount":0,"nodes":[{"id":0,"name":"عائلة برهم","generation":0,"parent":None}]}
    if data != expected:
        raise ValueError("Genealogy publication blocked pending consent review")
    parser=GenealogyPublication()
    parser.feed((root/"genealogy/index.html").read_text(encoding="utf-8"))
    if parser.suspicious or parser.nodes != [("li","0","عائلة برهم","0","")]:
        raise ValueError("Unexpected genealogy record in public HTML")

def validate(root, allow_incomplete=False):
    root=Path(root)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Expected a real build directory")
    present=set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("Unexpected symlink in public output")
        if path.is_dir():
            continue
        name=path.relative_to(root).as_posix()
        if not path.is_file() or name not in ALLOWED:
            raise ValueError("Unexpected public output; clean generated build directory privately")
        present.add(name)
    if not allow_incomplete and present != ALLOWED:
        raise ValueError("Required public files missing")
    if {"genealogy/index.html","genealogy/gaza.json"} <= present:
        validate_genealogy(root)
    return len(present)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("root")
    p.add_argument("--allow-incomplete",action="store_true")
    a=p.parse_args()
    print("Validated public file count:",validate(a.root,a.allow_incomplete))

