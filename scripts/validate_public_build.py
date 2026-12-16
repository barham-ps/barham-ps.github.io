"""Exact allowlist for published files; refuses stale output and symlinks."""
import argparse
import base64
import hashlib
import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path

ALLOWED = frozenset("""
index.html admin-export-pin.js cloudflare-2027.js cloudflare-2027.css atomic-guard.js portal.js runtime.js footer.js portal.css portal-csp.css surfaces.css barham-hills.webp barham-hills-small.webp tatreez.svg icon.svg app-icon-192.png app-icon-512.png favicon.png barham-emblem.webp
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

# Frozen reviewed public snapshot during the genealogy consent review.
# Change only after privacy approval; changing the script and pins in one PR
# is not independent approval, so repository review remains mandatory.
GENEALOGY_SHA256 = {
    "genealogy/index.html": "79c8b812ce3f4773ec31c4ad2c50e2ac2bd877935b92a319b55f1a3e98c94b2c",
    "genealogy/gaza.json": "fa49f588501c37101496aa97d931072d620010a911a9774179501b5d9c7b7c81",
    "genealogy/tree.css": "9ff13c3923f169796fa658b8acbad1aa00bca5906a61ac8bee0ed246c0c4f872",
    "genealogy/tree.js": "cc506b11172b86eb0dad5a27f92a635b53760280aa9f11fd41792cd8e2d2e4eb",
    "genealogy/explorer.js": "42d8736f738017e3e71c96fd4eccc9bdb43ce27bcf81c5b85fea2a32f74893ae",
}
# Only exact known non-public paths; a new public candidate fails closed.
NONPUBLIC = frozenset("""
database scripts worker wrangler.jsonc tests supabase dist node_modules vendor
deception/README.md deception/index.mjs deception/wrangler.json
PRIVACY-RESILIENCE.md RECOVERY.md SECURITY.md UPGRADE-REVIEW.md vercel.json OPERATIONS.md
backups isms compliance SECURITY-GOVERNANCE.md GOVERNANCE.md SCALE-READINESS.md NEXT-2027.md docs
families/IDENTITY-REGISTRY.md families/README.md families/admin/demo.js families/admin/identity-admin.js
families/admin/report-seal.svg families/preview families/registry-live.js families/registry-preview.js
""".split())
CONTROL_FILES = frozenset((".github", ".gitattributes", ".gitignore", "_config.yml"))
TEXT_SUFFIXES = frozenset((".html", ".js", ".css", ".json", ".txt", ".xml", ".svg", ".webmanifest"))
SECRET = re.compile(rb"(?<![A-Za-z0-9_-])(?:sb_secret_[A-Za-z0-9_-]{16,}|github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----)")
JWT = re.compile(rb"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,2048}\.([A-Za-z0-9_-]{5,8192})\.[A-Za-z0-9_-]{8,4096}(?![A-Za-z0-9_-])")

def validate_text(raw):
    # Report only an error class, never matches, values or contents.
    if SECRET.search(raw):
        raise ValueError("Potential private credential in public asset")
    for token in JWT.finditer(raw):
        payload=token.group(1)
        try:
            claims=json.loads(base64.urlsafe_b64decode(payload+b"="*(-len(payload)%4)))
        except (ValueError, UnicodeError):
            continue
        if isinstance(claims,dict) and (claims.get("role") in ("service_role","authenticated") or claims.get("sub")):
            raise ValueError("Potential privileged or personal JWT in public asset")

def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property in genealogy asset")
        result[key]=value
    return result

def validate_file(root,name):
    path=root/name
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink!=1:
        raise ValueError("Public asset must be a regular, unlinked file")
    if name in GENEALOGY_SHA256:
        if hashlib.sha256(path.read_bytes()).hexdigest()!=GENEALOGY_SHA256[name]:
            raise ValueError("Frozen genealogy asset differs from reviewed snapshot")
    if path.suffix.lower() in TEXT_SUFFIXES or name=="_headers":
        validate_text(path.read_bytes())

def is_excluded(name,entries):
    return any(name==item or name.startswith(item+"/") for item in entries)

def validate_source(root):
    root=Path(root)
    # This repository intentionally uses a simple Jekyll config. Fail closed if the
    # expected exclusions are removed, renamed or expressed using another syntax.
    config=(root/"_config.yml").read_text(encoding="utf-8")
    match=re.search(r"(?m)^exclude:\s*\n((?:[ \t]+- [^\n]+\n)+)",config)
    if not match or set(re.findall(r"(?m)^\s*- ([^\n]+)",match.group(1)))!=NONPUBLIC:
        raise ValueError("Jekyll exclusion policy changed; review public source scope")
    include=re.search(r"(?m)^include:\s*\n((?:[ \t]+- [^\n]+\n)+)",config)
    top_level=[line for line in config.splitlines() if line and not line[0].isspace() and not line.startswith("#")]
    if not include or set(re.findall(r"(?m)^\s*- ([^\n]+)",include.group(1)))!={".well-known"} or sorted(top_level)!=["exclude:","include:"]:
        raise ValueError("Jekyll inclusion policy changed; review public source scope")
    tracked=subprocess.check_output(["git","ls-files","-z"],cwd=root).decode("utf-8").split("\0")
    published={name for name in tracked if name and not is_excluded(name,NONPUBLIC|CONTROL_FILES)}
    if published!=ALLOWED:
        raise ValueError("Unexpected tracked public source inventory")
    for name in sorted(published):
        validate_file(root,name)
    validate_genealogy(root)
    return len(published)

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
    data=json.loads((root/"genealogy/gaza.json").read_text(encoding="utf-8"),object_pairs_hook=unique_object)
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
        validate_file(root,name)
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
    p.add_argument("--check-source",action="store_true")
    a=p.parse_args()
    print("Validated public file count:",validate_source(a.root) if a.check_source else validate(a.root,a.allow_incomplete))

