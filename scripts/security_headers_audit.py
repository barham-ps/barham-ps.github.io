"""Independent, read-only HTTP response audit for both owned portal origins.

HEAD only, fixed destinations, no cookies, no credentials, no response bodies.
Cloudflare policy regressions fail the check. GitHub-managed header gaps are
reported explicitly, never counted as passing controls.
"""
import argparse
import concurrent.futures
import datetime
import json
import re
import subprocess
import sys
from urllib.parse import urljoin

PAGES = "barham-ps.pages.dev"
GITHUB = "barham-ps.github.io"
HOSTS = (PAGES, GITHUB)
CORS_HEADERS = ("access-control-allow-origin", "access-control-allow-credentials",
                "access-control-allow-headers", "access-control-allow-methods",
                "access-control-expose-headers", "access-control-max-age",
                "access-control-allow-private-network")
ROUTES = (
    ("/", "public", 200),
    ("/trust/", "public", 200),
    ("/news/", "public", 200),
    ("/verify/", "public", 200),
    ("/martyrs/", "public", 200),
    ("/about/", "public", 200),
    ("/history/", "public", 200),
    ("/membership/", "public", 200),
    ("/en/", "public", 200),
    ("/en/history/", "public", 200),
    ("/en/membership/", "public", 200),
    ("/families", "relief", (301, 302, 307, 308)),
    ("/families/", "relief", 200),
    ("/families/admin/", "relief", 200),
    ("/families/admin/identity.html", "relief", (200, 301, 302, 307, 308)),
    ("/families/admin/identity", "relief", 200),
    ("/genealogy/", "genealogy", 200),
    ("/genealogy/gaza.json", "genealogy", 200),
    ("/security-firewall-check", "guard", 204),
    ("/__header-audit-not-found", "guard", 404),
)


def parse_headers(raw):
    """Ignore intermediary CONNECT/informational responses; inspect final block."""
    status, headers = None, {}
    for line in raw.splitlines():
        match = re.fullmatch(r"HTTP/\S+\s+(\d{3})(?:\s+.*)?", line)
        if match:
            status, headers = int(match.group(1)), {}
        elif ":" in line and status is not None:
            key, value = line.split(":", 1)
            key = key.strip().lower()
            headers[key] = headers[key] + ", " + value.strip() if key in headers else value.strip()
    if status is None:
        raise ValueError("Missing HTTP status")
    return status, headers


def probe(host, path, scheme="https"):
    if host not in HOSTS or scheme not in ("http", "https"):
        raise ValueError("Unapproved audit origin")
    command = ["curl", "-q", "--head", "--silent", "--show-error",
               "--no-location", "--connect-timeout", "6", "--max-time", "15",
               "--proto", "=" + scheme, "--user-agent", "PortalHeaderAudit/1.0",
               "--header", "Cache-Control: no-cache", "--dump-header", "-",
               "--output", "/dev/null"]
    if scheme == "https":
        command += ["--tlsv1.2"]
    result = subprocess.run(command + ["--", scheme + "://" + host + path],
                            capture_output=True, text=True, timeout=20, check=True)
    return parse_headers(result.stdout)


def header_checks(headers, category):
    """Check effective directives/values, not merely the existence of headers."""
    csp = headers.get("content-security-policy", "").lower()
    directives = {}
    duplicate = False
    for part in csp.split(";"):
        words = part.split()
        if words:
            duplicate |= words[0] in directives
            directives.setdefault(words[0], words[1:])
    hsts = headers.get("strict-transport-security", "")
    ages = re.findall(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?=;|$)", hsts, re.I)
    perms = headers.get("permissions-policy", "").lower()
    cache = {v.strip().lower() for v in headers.get("cache-control", "").split(",")}
    robots = {v.strip().lower() for v in headers.get("x-robots-tag", "").split(",")}
    checks = {
        "HSTS >= 1 year": len(ages) == 1 and "," not in hsts and int(ages[0]) >= 31536000,
        "CSP": not duplicate and directives.get("default-src") == ["'none'"]
        and directives.get("base-uri") == ["'none'"]
        and directives.get("script-src-attr", directives.get("script-src", directives.get("default-src"))) == ["'none'"]
        and all(not any(x in directives.get(d, []) for x in ("*", "http:", "https:", "data:", "blob:", "'unsafe-inline'", "'unsafe-eval'"))
                for d in ("script-src", "script-src-elem"))
        and directives.get("object-src", directives.get("default-src")) == ["'none'"]
        and directives.get("frame-ancestors") == ["'none'"]
        and not any(x in directives.get("script-src", []) for x in ("*", "'unsafe-inline'", "'unsafe-eval'")),
        "No unsafe inline styles": bool(csp) and not duplicate and all(
            set(directives.get(d, directives.get("style-src", directives.get("default-src", [])))).isdisjoint({"'unsafe-inline'", "data:", "https:", "http:", "*"})
            for d in ("style-src", "style-src-attr", "style-src-elem")),
        "X-Frame-Options": headers.get("x-frame-options", "").lower() == "deny",
        "X-Content-Type-Options": headers.get("x-content-type-options", "").lower() == "nosniff",
        "Referrer-Policy": headers.get("referrer-policy", "").lower() == "no-referrer",
        "Permissions-Policy": all(re.search(r"(?:^|,)\s*" + key + r"\s*=\s*\(\s*\)\s*(?:,|$)", perms)
                                  for key in ("camera", "microphone", "geolocation", "payment", "usb")),
        "COOP": headers.get("cross-origin-opener-policy", "") == "same-origin",
        "CORP": headers.get("cross-origin-resource-policy", "") == "same-origin",
        "No cookies": not any(key in headers for key in ("set-cookie", "set-cookie2")),
        "No-store": "no-store" in cache,
    }
    if category == "public":
        checks["No cross-origin document read"] = not any(key in headers for key in CORS_HEADERS)
    if category in ("relief", "genealogy", "guard"):
        checks["No-store"] = "no-store" in cache
        checks["Noindex"] = "noindex" in robots
        checks["Noarchive"] = "noarchive" in robots
        checks["No cross-origin browser read"] = not any(key in headers for key in CORS_HEADERS)
        if category in ("relief", "guard"):
            checks["Nofollow"] = "nofollow" in robots
    return checks


def document_policy(path, headers):
    # Evaluate the enforcing header only. A report-only or meta rule is
    # insufficient evidence for a current deployment at the Pages origin.
    raw = headers.get("content-security-policy", "")
    rules = {part.split()[0]: part.split()[1:] for part in raw.split(";") if part.strip()}
    restricted = ["'none'"]
    local = ["'self'"]
    widget = ["https://challenges.cloudflare.com"]
    api = ["https://vfxxghfmkmgdqrczeowx.supabase.co"]
    if path in ("/", "/families", "/families/"):
        return (rules.get("script-src") == local + widget and rules.get("frame-src") == widget
                and rules.get("style-src") == local and rules.get("form-action") == restricted
                and "hcaptcha.com" not in raw and "*" not in raw
                and (path == "/" or rules.get("connect-src") == api + widget))
    if path in ("/news/", "/verify/", "/genealogy/", "/martyrs/", "/families/admin/",
                "/families/admin/identity.html", "/families/admin/identity"):
        connects = api if path.startswith("/families/admin/") or path == "/martyrs/" else restricted
        return (rules.get("connect-src") == connects and rules.get("script-src") == local
                and rules.get("style-src") == local and rules.get("trusted-types") == restricted
                and rules.get("require-trusted-types-for") == ["'script'"]
                and all(rules.get(k) == restricted for k in
                        ("frame-src", "form-action", "worker-src", "script-src-attr", "style-src-attr")))
    return None


def inspect(host, route, fetch=probe):
    path, category, expected = route
    try:
        status, headers = fetch(host, path)
        # GitHub Pages has no Worker health endpoint or control over these headers.
        if host == GITHUB and category == "guard":
            expected = 404
        statuses = expected if isinstance(expected, tuple) else (expected,)
        checks = {"HTTP status": status in statuses, **header_checks(headers, category)}
        if path == "/families":
            checks["Same-origin HTTPS redirect"] = (
                urljoin("https://" + host + path, headers.get("location", "")) ==
                "https://" + host + "/families/")
        if path.endswith("/identity.html") and status in (301, 302, 307, 308):
            checks["Same-origin HTTPS redirect"] = (
                urljoin("https://" + host + path, headers.get("location", "")) ==
                "https://" + host + "/families/admin/identity")
        required = set(checks) if host == PAGES else {"HTTP status", "HSTS >= 1 year", "Same-origin HTTPS redirect"}
        if path in ("/trust/", "/about/", "/history/", "/membership/", "/en/", "/en/history/", "/en/membership/"):
            effective = headers.get("content-security-policy", "").lower()
            directives = {part.split()[0]: part.split()[1:] for part in effective.split(";") if part.strip()}
            checks["COEP credentialless"] = headers.get("cross-origin-embedder-policy", "").lower() == "credentialless"
            checks["Strict static CSP"] = all(directives.get(key) == value for key, value in {
                "script-src": ["'none'"], "style-src": ["'self'"], "form-action": ["'none'"],
                "trusted-types": ["'none'"], "require-trusted-types-for": ["'script'"]}.items())
            if host == PAGES:
                required.update(("COEP credentialless", "Strict static CSP"))
        if host == PAGES:
            scoped = document_policy(path, headers)
            if scoped is not None:
                checks["Route-specific CSP"] = scoped
                required.add("Route-specific CSP")
            checks["Edge guard"] = headers.get("x-family-guard") == (
                "active" if status == 204 else "omega-denied" if category == "guard" else "omega-pages")
            required.add("Edge guard")
        return {"path": path, "status": status,
                "checks": {k: "PASS" if v else "FAIL" if k in required else "HOSTING_LIMIT"
                           for k, v in checks.items()}}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"path": path, "checks": {"Connection": "FAIL"}, "error_type": type(exc).__name__}


def inspect_redirect(host, fetch=probe):
    try:
        status, headers = fetch(host, "/", "http")
        valid = status in (301, 302, 307, 308) and headers.get("location") == "https://" + host + "/"
        return {"path": "http:///", "status": status, "checks": {"HTTPS redirect": "PASS" if valid else "FAIL"}}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"path": "http:///", "checks": {"Connection": "FAIL"}, "error_type": type(exc).__name__}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=HOSTS, action="append", help="Default: audit both published origins")
    args = parser.parse_args()
    report = {"checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "origins": {}}
    failed = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        for host in args.host or HOSTS:
            routes = [r for r in ROUTES if host == PAGES or r[0] != "/families/admin/identity"]
            result = [*executor.map(lambda route: inspect(host, route), routes), inspect_redirect(host)]
            for row in result:
                failed |= "FAIL" in row["checks"].values()
            report["origins"][host] = result
    print(json.dumps(report, indent=2))
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
