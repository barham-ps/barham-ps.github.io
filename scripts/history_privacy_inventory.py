#!/usr/bin/env python3
"""Read-only scope inventory of genealogy history; never print path, OID or data."""
import subprocess
from pathlib import Path

def inventory(repo):
    def git(*args, input=None):
        return subprocess.run(["git", "-C", str(repo), *args], input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ValueError("Full history is required")
    refs = int(len(git("for-each-ref", "--format=%(objectname)", "refs/heads", "refs/remotes", "refs/tags").splitlines()))
    # Path-limited reachable objects only. PR-internal refs, cached views and external clones are not included.
    objects = {}
    for line in git("rev-list", "--objects", "--all", "--", "genealogy/").splitlines():
        oid, sep, name = line.partition(b" ")
        if sep and name.startswith(b"genealogy/"):
            objects[oid] = name
    if not objects:
        return refs, 0, 0
    types = git("cat-file", "--batch-check=%(objectname) %(objecttype)", input=b"\n".join(objects)+b"\n")
    count = candidates = 0
    for line in types.splitlines():
        oid, kind = line.split()
        if kind == b"blob":
            count += 1
            if objects[oid].lower().endswith((b".html",b".json",b".csv",b".js",b".xlsx",b".sql",b".txt")):
                candidates += 1
    return refs, count, candidates

if __name__ == "__main__":
    try:
        refs, blobs, candidates = inventory(Path.cwd())
    except (ValueError, subprocess.CalledProcessError):
        raise SystemExit("History inventory failed; no confidential diagnostic emitted")
    print("Reachable branch/tag refs:", refs)
    print("Distinct genealogy directory blob objects:", blobs)
    print("Candidate data-bearing historical blob objects:", candidates)
    print("Inventory only: neither PII confirmation nor deletion. Cached PR refs, forks and clones are outside this result.")
