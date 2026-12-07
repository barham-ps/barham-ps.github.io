"""Serve only the exact Barham-PS public release through the original Python guard.

This entry point is for a real WSGI host with persistent local disk. It does not
proxy the Supabase API, change existing Pages routing, or trust client IP headers.
"""
from __future__ import annotations

import os
import re
import sys
import mimetypes
from fnmatch import fnmatchcase
from pathlib import Path
from http import HTTPStatus

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from validate_public_build import ALLOWED, validate
from albo3d import Config
from albo3d_plus import build

TYPES = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".html": "text/html; charset=utf-8", ".json": "application/json",
         ".webmanifest": "application/manifest+json", ".svg": "image/svg+xml",
         ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8"}

def routes():
    out = {}
    for name in ALLOWED - {"_headers"}:
        out["/" + name] = name
        if name == "index.html":
            out["/"] = name
        elif name.endswith("/index.html"):
            stem = "/" + name[:-len("/index.html")]
            out[stem] = out[stem + "/"] = name
        elif name.endswith(".html"):
            out["/" + name[:-5]] = name
    return out

def header_rules(path):
    rules = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.startswith("/"):
            rules.append((raw, {}))
            continue
        if raw.strip().startswith("! "):
            key = raw.strip()[2:].strip()
            if not rules or not re.fullmatch(r"[A-Za-z0-9-]+", key):
                raise ValueError("Invalid release header removal")
            rules[-1][1][key.lower()] = None
            continue
        key, sep, value = raw.strip().partition(":")
        if not rules or not sep or not value.strip() or not re.fullmatch(r"[A-Za-z0-9-]+", key):
            raise ValueError("Invalid release header policy")
        rules[-1][1][key.lower()] = (key, value.strip())
    if not rules or rules[0][0] != "/*" or "content-security-policy" not in rules[0][1]:
        raise ValueError("Missing global security policy")
    return rules

def make_portal(root: Path, state: Path, hosts: tuple[str, ...], secret: bytes,
                enforce=False, trusted_proxies=()):
    root, state = Path(root).resolve(), Path(state).resolve()
    if not hosts or any(not re.fullmatch(r"[A-Za-z0-9.-]+", h) for h in hosts):
        raise ValueError("Configure explicit allowed host names")
    if len(secret) < 32:
        raise ValueError("Configure a private random secret of at least 32 bytes")
    if state == root or state.is_relative_to(root) or root.is_relative_to(state):
        raise ValueError("State and public release must be separate")
    validate(root)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not state.is_dir() or state.stat().st_mode & 0o077:
        raise ValueError("State directory must be private (0700)")
    for name in ("state.db", "audit.jsonl"):
        p = state / name
        if p.is_symlink() or (p.exists() and not p.is_file()):
            raise ValueError("Unsafe state file")
    lookup, rules = routes(), header_rules(root / "_headers")

    def serve(env, sr):
        method, path = env.get("REQUEST_METHOD", ""), env.get("PATH_INFO", "")
        host = env.get("HTTP_HOST", "").lower()
        if not any(host == h.lower() or re.fullmatch(re.escape(h.lower()) + r":[0-9]{1,5}", host) for h in hosts):
            sr("400 Bad Request", [("Cache-Control", "no-store"), ("Content-Length", "0")])
            return []
        if method not in ("GET", "HEAD"):
            sr("405 Method Not Allowed", [("Allow", "GET, HEAD"), ("Cache-Control", "no-store"),
                                          ("Content-Length", "0")])
            return []
        # Never normalize a request to another resource. WSGI has already decoded
        # the path; only exact public routes are accepted.
        name = lookup.get(path)
        status = 200 if name is not None else 404
        name = name or "404.html"
        target = root / name
        if target.is_symlink() or target.resolve() != target or not target.is_file():
            sr("503 Service Unavailable", [("Cache-Control", "no-store"), ("Content-Length", "0")])
            return []
        body = target.read_bytes()
        headers = {}
        for pattern, row in rules:
            if fnmatchcase(path, pattern):
                for key, value in row.items():
                    if value is None:
                        headers.pop(key, None)
                    else:
                        headers[key] = value
        if status != 200:
            headers["cache-control"] = ("Cache-Control", "no-store")
        headers["content-type"] = ("Content-Type", TYPES.get(target.suffix, mimetypes.guess_type(name)[0] or "application/octet-stream"))
        headers["content-length"] = ("Content-Length", str(len(body)))
        sr(f"{status} {HTTPStatus(status).phrase}", list(headers.values()))
        return [] if method == "HEAD" else [body]

    cfg = Config(enforce=enforce, allowed_hosts=hosts, allowed_methods=("GET","HEAD"),
                 secret=secret, trusted_proxies=tuple(trusted_proxies), log_path=str(state / "audit.jsonl"))
    return build(serve, cfg, store_path=str(state / "state.db"), behavior=True, dlp=True)

def from_environment():
    os.umask(0o077)
    return make_portal(Path(os.environ["ALBO3D_PUBLIC_ROOT"]), Path(os.environ["ALBO3D_STATE_DIR"]),
        tuple(x.strip() for x in os.environ["ALBO3D_ALLOWED_HOSTS"].split(",") if x.strip()),
        os.environ["ALBO3D_SECRET"].encode(), enforce=os.environ.get("ALBO3D_ENFORCE") == "1",
        trusted_proxies=tuple(x.strip() for x in os.environ.get("ALBO3D_TRUSTED_PROXIES","").split(",") if x.strip()))
