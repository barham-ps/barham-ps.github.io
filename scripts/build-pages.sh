#!/bin/sh
set -eu
python3 scripts/verify-edge-paths.py
mkdir -p dist
# Fail before publication if a previous build left unexpected files.
python3 scripts/validate_public_build.py --allow-incomplete dist
cp index.html admin-export-pin.js cloudflare-2027.js cloudflare-2027.css atomic-guard.js portal.js runtime.js footer.js portal.css portal-csp.css icon.svg app-icon-192.png app-icon-512.png favicon.png barham-emblem.webp manifest.webmanifest sw.js security-config.js captcha.js _headers dist/
cp robots.txt sitemap.xml public.css 404.html route-entry.js dist/
mkdir -p dist/lib
cp lib/supabase-2.119.2.js lib/qrcode-1.0.0.min.js lib/*-LICENSE.txt dist/lib/
mkdir -p dist/fonts
cp fonts/royal.css fonts/*.woff2 fonts/*OFL.txt dist/fonts/
for page in about history membership en en/history en/membership news verify; do
  mkdir -p "dist/$page"
  cp "$page/index.html" "dist/$page/"
done

# Publish the genealogy viewer and its static assets.
mkdir -p dist/genealogy
cp genealogy/index.html genealogy/tree.css genealogy/tree.js genealogy/explorer.js genealogy/gaza.json dist/genealogy/

# Publish the memorial section and the legacy URL retirement notice.
mkdir -p dist/martyrs
cp martyrs/index.html martyrs/memorial.css martyrs/memorial.js martyrs/admin.js martyrs/Barham_Martyrs_Register.html dist/martyrs/

# Publish only the active family registry and its admin page.
mkdir -p dist/families/admin
cp families/index.html families/registry-identity.js families/royal-family.css dist/families/
cp families/admin/index.html families/admin/identity.html families/admin/admin-live.js families/admin/admin-relief.css families/admin/report-xlsx.js dist/families/admin/

# Public security transparency page (no private audit details).
mkdir -p dist/trust
cp trust/index.html dist/trust/

mkdir -p dist/.well-known
cp .well-known/security.txt dist/.well-known/

# RFC 9116 legacy discovery fallback, in addition to the canonical location.
cp .well-known/security.txt dist/security.txt

# Cloudflare-specific static public design. Trust remains byte-identical to reviewed source.
# These pages have a deliberately script-free CSP; do not introduce JavaScript.
for page in about/index.html history/index.html membership/index.html en/index.html en/history/index.html en/membership/index.html; do
  python3 - "$page" <<'PY_DESIGN'
from pathlib import Path
import sys
p = Path("dist") / sys.argv[1]
s = p.read_text(encoding="utf-8")
assert "<html " in s and "</head>" in s
assert "data-barham-next" not in s
s = s.replace("<html ", '<html data-barham-next="2027" ', 1)
s = s.replace("</head>", '<link rel="stylesheet" href="/cloudflare-2027.css?v=2" integrity="sha384-Ga9U8lXiEX0HRw3G/krl/3LAwDJlXAl8AtPVQZXpm6sxpz/sZ+rNsE+ewlKD4M03" crossorigin="anonymous"></head>', 1)
p.write_text(s, encoding="utf-8")
PY_DESIGN
done

# Cloudflare is the requested public deployment origin. Keep source-host
# metadata intact for GitHub Pages; rewrite only public discovery metadata.
python3 - <<'PY_SEO'
from pathlib import Path
import re
old = "https://barham-ps.github.io/"
new = "https://barham-ps.pages.dev/"
root = Path("dist")
for name in ("index.html", "about/index.html", "history/index.html", "membership/index.html", "en/index.html", "en/history/index.html", "en/membership/index.html", "news/index.html", "verify/index.html"):
    p = root / name
    s = p.read_text(encoding="utf-8")
    s = re.sub(r"<(?:link|meta)\b[^>]*>", lambda m: m.group(0).replace(old, new) if re.search(r'\b(?:canonical|alternate|og:url|og:image|twitter:image)\b', m.group(0)) else m.group(0), s, flags=re.I)
    p.write_text(s, encoding="utf-8")
for name in ("robots.txt", "sitemap.xml"):
    p = root / name
    p.write_text(p.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
PY_SEO

python3 scripts/validate_public_build.py dist

