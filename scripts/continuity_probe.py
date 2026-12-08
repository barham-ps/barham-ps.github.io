#!/usr/bin/env python3
"""Independent public mirror byte checks. No DNS changes, credentials or production data."""
import argparse,hashlib,json
from pathlib import Path
from release_verify import fetch, verify_full
ORIGINS=("barham-ps.pages.dev","barham-ps-github-io.m0had-b0rh0m.workers.dev","barham-ps.github.io")
ASSETS=("index.html","portal.js","portal.css","security-config.js","runtime.js")
def observe(source,fetcher=fetch,github_source=None,full=False):
    root=Path(source)
    github_root=Path(github_source) if github_source is not None else root
    status={}
    for host in ORIGINS:
        try:
            expected_root=github_root if host==ORIGINS[2] else root
            expected={p:hashlib.sha256((expected_root/p).read_bytes()).digest() for p in ASSETS}
            if full:
                report=verify_full(expected_root,host,fetcher)
                status[host]="matching" if report["full_public_parity"] else "unverified"
                continue
            matched=all(hashlib.sha256(fetcher(host,"/" if p=="index.html" else "/"+p)).digest()==h for p,h in expected.items())
            status[host]="matching" if matched else "mismatch"
        except Exception:status[host]="unavailable"
    # Match only the exact release. Report fallback candidate, never switch DNS.
    candidates=[host for host in ORIGINS[:2] if status[host]=="matching"]
    return {"origins":status,"edge_candidate":candidates[0] if candidates else None,
            "redundant_edge_copy":len(candidates)==2,"public_content_copy":status[ORIGINS[2]]=="matching",
            "both_requested_sites_verified":all(status[host]=="matching" for host in (ORIGINS[0],ORIGINS[2])),
            "scope":"all-comparable-public-assets" if full else "five-sentinel-assets"}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--source-dir",default="dist");p.add_argument("--github-source",default=".");p.add_argument("--full",action="store_true");a=p.parse_args()
    result=observe(a.source_dir,github_source=a.github_source,full=a.full);print(json.dumps(result,sort_keys=True))
    if not (result["redundant_edge_copy"] and result["both_requested_sites_verified"]):raise SystemExit(1)
