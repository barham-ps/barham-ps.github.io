#!/usr/bin/env python3
"""Bind edge source, deployment config and generated Pages module to a release digest."""
import hashlib
import sys
from pathlib import Path
from release_inventory import manifest as public_manifest

ROOT=Path(__file__).resolve().parent.parent

def digest_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("unexpected non-regular release input")
    return hashlib.sha256(path.read_bytes()).hexdigest()

def edge_manifest(dist, stage, root=ROOT):
    dist,stage,root=map(Path,(dist,stage,root))
    public=public_manifest(dist)
    # Every generated static path must be byte-for-byte identical to dist.
    expected={line.split("  ",1)[1] for line in public.splitlines()}
    actual={str(p.relative_to(stage)) for p in stage.rglob("*") if p.is_file()}
    if actual != expected|{"_worker.js"} or any(p.is_symlink() for p in stage.rglob("*")):
        raise ValueError("unexpected Pages staging artifact")
    for line in public.splitlines():
        sha,path=line.split("  ",1)
        if digest_file(stage/path)!=sha:
            raise ValueError("Pages asset differs from approved public release")
    sources=sorted((root/"worker").rglob("*.mjs"))
    if not sources or root/"worker/guard.mjs" not in sources:
        raise ValueError("Worker entry missing")
    sources += [root/"wrangler.jsonc",root/"scripts/build-pages-edge.py"]
    edge="".join(f"{digest_file(p)}  source/{p.relative_to(root)}\n" for p in sources)
    return public+edge+f"{digest_file(stage/'_worker.js')}  generated/_worker.js\n"

if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("Usage: edge_release_manifest.py DIST PAGES_STAGE")
    sys.stdout.write(edge_manifest(*sys.argv[1:]))
