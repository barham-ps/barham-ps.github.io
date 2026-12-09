#!/usr/bin/env python3
"""Read-only, fail-closed correlation of security check signals for one Git commit."""
import argparse,json,re,sys
from pathlib import Path
from independent_approval import read_small,unique_json
# Pin provider identities; similarly named third-party check runs cannot satisfy coverage.
EXPECTED={
 "malware":("malware-scan",15368),
 "history_secrets":("gitleaks",15368),
 "source_analysis":("codeql (javascript-typescript)",15368),
 "workflow_analysis":("codeql (actions)",15368),
 "dependency_review":("dependency-inventory",15368),
 "web_analysis":("zap-baseline",15368),
 "network_ids_lab":("free-open-source-tooling / Isolated functional lab / ids",15368),
 "waf_lab":("free-open-source-tooling / Isolated functional lab / waf",15368),
 "recovery_lab":("free-open-source-tooling / Free scanner / recovery",15368),
 "release_gate":("release-gate",15368),
 "edge_worker":("Workers Builds: barham-ps-github-io",85455),
 "edge_pages":("Cloudflare Pages",85455),
}
def matrix(payload,commit):
    if not re.fullmatch(r"[0-9a-f]{40}",commit):raise ValueError("invalid commit")
    if not isinstance(payload,dict) or type(payload.get("total_count")) is not int or not isinstance(payload.get("check_runs"),list):
        raise ValueError("invalid check result inventory")
    runs=payload["check_runs"]
    if len(runs)!=payload["total_count"]:raise ValueError("incomplete check result list")
    # An overlapping page or ambiguous repeated identifier must never hide a failure.
    ids=set()
    for check in runs:
        if not isinstance(check,dict) or type(check.get("id")) is not int or check["id"]<0 or check["id"] in ids:
            raise ValueError("invalid or duplicate check identity")
        ids.add(check["id"])
        app=check.get("app")
        if app is not None and (not isinstance(app,dict) or type(app.get("id")) is not int):
            raise ValueError("invalid provider identity")
    signals={}
    for category,(name,app) in EXPECTED.items():
        candidates=[c for c in runs if c.get("name")==name and c.get("head_sha")==commit and (c.get("app") or {}).get("id")==app]
        if not candidates:signals[category]="missing";continue
        latest=max(candidates,key=lambda c:c["id"])
        signals[category]="pass" if latest.get("status")=="completed" and latest.get("conclusion")=="success" else "failed" if latest.get("status")=="completed" else "pending"
    counts={state:sum(v==state for v in signals.values()) for state in ("pass","failed","missing","pending")}
    return {"signals":signals,"counts":counts,"decision":"pass" if counts["pass"]==len(EXPECTED) else "review"}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("commit");p.add_argument("check_file");p.add_argument("--require-pass",action="store_true")
    a=p.parse_args()
    data=Path(a.check_file)
    try:
        out=matrix(unique_json(read_small(data,10*1024*1024)),a.commit)
    except (ValueError,OSError,TypeError,KeyError):
        raise SystemExit("Security signal inventory rejected")
    print(json.dumps(out,sort_keys=True))
    if a.require_pass and out["decision"]!="pass":sys.exit(1)
