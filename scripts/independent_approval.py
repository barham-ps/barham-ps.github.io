#!/usr/bin/env python3
"""Offline, two-custodian Ed25519 approval verifier. Never stores private keys."""
import argparse
import hashlib
import json
import os
import stat
import re
import subprocess
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROLES=("release_owner","independent_security_reviewer")
PURPOSES={"release","recovery","human-security-review","audit-anchor"}
HEX=re.compile(r"[0-9a-f]{64}")
COMMIT=re.compile(r"[0-9a-f]{40}")
def read_small(path,limit):
    p=Path(path)
    # Evidence is untrusted: refuse symlinks, special files and unbounded reads.
    # The descriptor, rather than a separately checked pathname, is authoritative.
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise ValueError("evidence verification requires a supported POSIX filesystem")
    try:
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|getattr(os,"O_CLOEXEC",0))
    except OSError as exc:
        raise ValueError("invalid evidence file") from exc
    try:
        with os.fdopen(fd,"rb",closefd=False) as stream:
            before=os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size>limit:
                raise ValueError("invalid evidence file")
            raw=stream.read(limit+1)
            after=os.fstat(fd)
            if len(raw)>limit or len(raw)!=before.st_size or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                raise ValueError("evidence changed during read")
            return raw
    finally:
        os.close(fd)

def unique_json(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:
                raise ValueError("duplicate evidence field")
            result[key]=value
        return result
    def invalid_constant(value):
        raise ValueError("nonfinite evidence value")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid_constant)
def run(*args, data=None):
    return subprocess.run(["openssl",*map(str,args)],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=10).stdout
def public_fingerprint(path):
    data=read_small(path,8192)
    # SPKI DER prefix for Ed25519 only; rejects arbitrary algorithms and private keys.
    der=run("pkey","-pubin","-outform","DER",data=data)
    if len(der)!=44 or der[:12]!=bytes.fromhex("302a300506032b6570032100"):
        raise ValueError("only Ed25519 public keys allowed")
    return hashlib.sha256(der).hexdigest()
def verify(bundle,trust,expected_commit,expected_digest,purpose,now=None):
    now=now or datetime.now(timezone.utc)
    if not COMMIT.fullmatch(expected_commit) or not HEX.fullmatch(expected_digest) or purpose not in PURPOSES:
        raise ValueError("invalid expected identity")
    bundle,trust=Path(bundle),Path(trust)
    pin=unique_json(read_small(trust/"trust.json",4096))
    if set(pin)!=set(ROLES) or any(not isinstance(v,str) or not HEX.fullmatch(v) for v in pin.values()) or len(set(pin.values()))!=2:
        raise ValueError("two independently pinned keys required")
    raw=read_small(bundle/"approval.json",4096)
    payload=unique_json(raw)
    if set(payload)!={"schema","purpose","commit","digest","issued_at","expires_at","decision"} or type(payload["schema"]) is not int or payload["schema"]!=1 or payload["purpose"]!=purpose or payload["commit"]!=expected_commit or payload["digest"]!=expected_digest or payload["decision"]!="approve":
        raise ValueError("approval does not bind expected action")
    if raw!=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode():
        raise ValueError("noncanonical approval")
    issued=datetime.strptime(payload["issued_at"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    expires=datetime.strptime(payload["expires_at"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if not issued<=now<expires or expires-issued>timedelta(days=7):
        raise ValueError("expired or excessive approval window")
    for role in ROLES:
        key=trust/(role+".pem")
        if public_fingerprint(key)!=pin[role]:
            raise ValueError("key does not match enrolled fingerprint")
        sig=read_small(bundle/(role+".sig"),64)
        if len(sig)!=64:raise ValueError("invalid signature")
        # Work from the exact validated byte snapshots, not mutable caller files.
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp)
            (t/"key").write_bytes(read_small(key,8192))
            if public_fingerprint(t/"key")!=pin[role]:raise ValueError("key changed")
            (t/"data").write_bytes(raw);(t/"sig").write_bytes(sig)
            run("pkeyutl","-verify","-pubin","-inkey",t/"key","-rawin","-in",t/"data","-sigfile",t/"sig")
    return True

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("bundle");p.add_argument("trust");p.add_argument("commit");p.add_argument("digest");p.add_argument("purpose",choices=sorted(PURPOSES))
    a=p.parse_args()
    try:verify(a.bundle,a.trust,a.commit,a.digest,a.purpose)
    except (ValueError,OSError,subprocess.SubprocessError,TypeError,KeyError):raise SystemExit("Independent approval not verified")
    print("Two distinct pinned signatures verified for requested commitment; custody and human independence require separate evidence.")
