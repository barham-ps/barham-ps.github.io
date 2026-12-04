#!/bin/sh
set -eu
mkdir -p dist
# Fail before publication if a previous build left unexpected files.
python3 scripts/validate_public_build.py --allow-incomplete dist
cp index.html atomic-guard.js portal.js runtime.js footer.js portal.css icon.svg app-icon-192.png app-icon-512.png favicon.png barham-emblem.webp manifest.webmanifest sw.js security-config.js captcha.js _headers dist/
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

python3 scripts/validate_public_build.py dist

