#!/usr/bin/env python3
"""Private, offline encrypted recovery set verification. Never decrypts or uploads data."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from independent_approval import verify

def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()

def verify_recovery(root,commit,trust,approval):
    root=Path(root)
    manifest=root/"inventory.json"
    if root.is_symlink() or manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size>1024*1024:
        raise ValueError("invalid inventory")
    raw=manifest.read_bytes()
    inventory=json.loads(raw)
    if set(inventory)!={"schema","files"} or inventory["schema"]!=1 or not isinstance(inventory["files"],list) or not 2<=len(inventory["files"])<=10000:
        raise ValueError("invalid recovery set")
    verify(approval,trust,commit,hashlib.sha256(raw).hexdigest(),"recovery")
    names=set(); kinds=set()
    for row in inventory["files"]:
        if set(row)!={"name","kind","sha256","bytes"}:raise ValueError("invalid entry")
        name=row["name"]
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}\.gpg",name) or name in names or row["kind"] not in {"database","storage"} or type(row["bytes"]) is not int or row["bytes"]<=0 or not isinstance(row["sha256"],str) or not re.fullmatch(r"[0-9a-f]{64}",row["sha256"]):
            raise ValueError("invalid archive metadata")
        path=root/name
        if path.is_symlink() or not path.is_file() or path.stat().st_size!=row["bytes"] or digest(path)!=row["sha256"]:
            raise ValueError("archive integrity failure")
        names.add(name);kinds.add(row["kind"])
    if kinds!={"database","storage"} or {p.name for p in root.iterdir()}!=names|{"inventory.json"}:
        raise ValueError("incomplete or unreviewed recovery set")
    return len(names)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("root");p.add_argument("commit");p.add_argument("trust");p.add_argument("approval")
    a=p.parse_args()
    try:count=verify_recovery(a.root,a.commit,a.trust,a.approval)
    except (ValueError,OSError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError):raise SystemExit("Recovery set verification failed")
    print(f"{count} archive checksums and signed inventory verified; decryption and isolated database/application restore still required.")
