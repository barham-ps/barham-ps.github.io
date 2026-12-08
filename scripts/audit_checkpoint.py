#!/usr/bin/env python3
"""Verify two signed checkpoint commitments, reject a changed historical anchor.
Preserve the trusted old checkpoint separately; no public logs/digests.
"""
import argparse,hashlib,json,re,subprocess
from pathlib import Path
from independent_approval import verify,read_small
HEX=re.compile(r"[0-9a-f]{64}")
def unique_fields(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError("duplicate checkpoint field")
        result[key]=value
    return result
def parse(path):
    raw=read_small(path,4096);d=json.loads(raw,object_pairs_hook=unique_fields)
    if not isinstance(d,dict) or set(d)!={"schema","position","digest","prior_position","prior_digest"} or type(d["schema"]) is not int or d["schema"]!=1:
        raise ValueError("invalid checkpoint")
    if any(type(d[k]) is not int or d[k]<0 for k in ("position","prior_position")) or d["position"]<d["prior_position"]:
        raise ValueError("invalid position")
    if any(not isinstance(d[k],str) or not HEX.fullmatch(d[k]) for k in ("digest","prior_digest")):
        raise ValueError("invalid digest")
    if d["prior_position"]==0 and d["prior_digest"]!="0"*64:raise ValueError("invalid genesis")
    if d["position"]==d["prior_position"] and d["digest"]!=d["prior_digest"]:raise ValueError("changed stationary checkpoint")
    return raw,d
def check(old,new,trust,bundle,commit):
    _,prior=parse(old);raw,current=parse(new)
    if current["prior_position"]!=prior["position"] or current["prior_digest"]!=prior["digest"]:
        raise ValueError("historical checkpoint mismatch")
    verify(bundle,trust,commit,hashlib.sha256(raw).hexdigest(),"audit-anchor")
    return True
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("old","new","trust","bundle","commit"):p.add_argument(name)
    a=p.parse_args()
    try:check(a.old,a.new,a.trust,a.bundle,a.commit)
    except (ValueError,OSError,TypeError,KeyError,subprocess.SubprocessError):raise SystemExit("Independent audit checkpoint rejected")
    print("Signed checkpoint and historical prefix verified; store separately in immutable custody.")
