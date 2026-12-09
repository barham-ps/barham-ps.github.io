#!/usr/bin/env python3
"""Private, offline encrypted recovery set verification. Never decrypts or uploads data."""
import argparse
import hashlib
import os
import stat
import re
import subprocess
from pathlib import Path
from independent_approval import verify,read_small,unique_json

def digest(path,expected_size):
    # Hash exactly the approved byte count from a single regular-file descriptor.
    if not hasattr(os,"O_NOFOLLOW") or not hasattr(os,"O_NONBLOCK"):
        raise ValueError("unsupported evidence filesystem")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|getattr(os,"O_CLOEXEC",0))
    except OSError as exc:
        raise ValueError("invalid archive") from exc
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size!=expected_size:
            raise ValueError("invalid archive size or type")
        h=hashlib.sha256()
        remaining=expected_size
        with os.fdopen(fd,"rb",closefd=False) as stream:
            while remaining:
                chunk=stream.read(min(remaining,1024*1024))
                if not chunk:raise ValueError("truncated archive")
                h.update(chunk);remaining-=len(chunk)
            if stream.read(1):raise ValueError("archive grew")
        after=os.fstat(fd)
        if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("archive changed during verification")
        return h.hexdigest()
    finally:
        os.close(fd)

def verify_recovery(root,commit,trust,approval):
    root=Path(root)
    manifest=root/"inventory.json"
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid inventory directory")
    raw=read_small(manifest,1024*1024)
    inventory=unique_json(raw)
    if set(inventory)!={"schema","files"} or type(inventory["schema"]) is not int or inventory["schema"]!=1 or not isinstance(inventory["files"],list) or not 2<=len(inventory["files"])<=10000:
        raise ValueError("invalid recovery set")
    verify(approval,trust,commit,hashlib.sha256(raw).hexdigest(),"recovery")
    names=set(); kinds=set()
    for row in inventory["files"]:
        if set(row)!={"name","kind","sha256","bytes"}:raise ValueError("invalid entry")
        name=row["name"]
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}\.gpg",name) or name in names or row["kind"] not in {"database","storage"} or type(row["bytes"]) is not int or row["bytes"]<=0 or not isinstance(row["sha256"],str) or not re.fullmatch(r"[0-9a-f]{64}",row["sha256"]):
            raise ValueError("invalid archive metadata")
        path=root/name
        if digest(path,row["bytes"])!=row["sha256"]:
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
