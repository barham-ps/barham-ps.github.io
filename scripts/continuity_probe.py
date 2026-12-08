#!/usr/bin/env python3
"""Independent public mirror byte checks. No DNS changes, credentials or production data."""
import argparse,hashlib,json
from pathlib import Path
from release_verify import fetch
ORIGINS=("barham-ps.pages.dev","barham-ps-github-io.m0had-b0rh0m.workers.dev","barham-ps.github.io")
ASSETS=("index.html","portal.js","portal.css","security-config.js","runtime.js")
def observe(source,fetcher=fetch):
    root=Path(source)
    expected={p:hashlib.sha256((root/p).read_bytes()).digest() for p in ASSETS}
    status={}
    for host in ORIGINS:
        try:
            matched=all(hashlib.sha256(fetcher(host,"/" if p=="index.html" else "/"+p)).digest()==h for p,h in expected.items())
            status[host]="matching" if matched else "mismatch"
        except Exception:status[host]="unavailable"
    # Match only the exact release. Report fallback candidate, never switch DNS.
    candidates=[host for host in ORIGINS[:2] if status[host]=="matching"]
    return {"origins":status,"edge_candidate":candidates[0] if candidates else None,
            "redundant_edge_copy":len(candidates)==2,"public_content_copy":status[ORIGINS[2]]=="matching"}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--source-dir",default="dist");a=p.parse_args()
    result=observe(a.source_dir);print(json.dumps(result,sort_keys=True))
    if not result["redundant_edge_copy"]:raise SystemExit(1)
