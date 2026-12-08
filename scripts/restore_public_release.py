#!/usr/bin/env python3
"""Verify and recover an attested public release in a fresh directory; never deploy."""
import argparse
import json
import shutil
import tarfile
from pathlib import Path, PurePosixPath
from release_inventory import manifest
from release_transparency import verify
from validate_public_build import ALLOWED

MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_ARCHIVE = 80 * 1024 * 1024

def restore_tar(archive, destination, allow=ALLOWED):
    archive, destination = Path(archive), Path(destination)
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > MAX_ARCHIVE:
        raise ValueError("Invalid archive input")
    if destination.exists() or destination.is_symlink():
        raise ValueError("Recovery destination already exists")
    parents = {str(p) for n in allow for p in PurePosixPath(n).parents}
    with tarfile.open(archive, "r:") as tar:
        seen = set()
        files = {}
        total = 0
        for member in tar:
            name = member.name.removeprefix("./")
            if name == "":
                name = "."
            if name in seen or len(seen) >= len(allow) + len(parents):
                raise ValueError("Duplicate or excessive archive entries")
            seen.add(name)
            if member.isdir() and name in parents and member.size == 0:
                continue
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or name not in allow:
                raise ValueError("Unexpected archive member or type")
            if member.size < 0 or member.size > MAX_FILE or total + member.size > MAX_TOTAL:
                raise ValueError("Archive size limit exceeded")
            total += member.size
            files[name] = member
        if set(files) != set(allow):
            raise ValueError("Incomplete recovery inventory")
        destination.mkdir(mode=0o700)
        try:
            for name, member in files.items():
                path = destination / name
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with tar.extractfile(member) as source, path.open("xb") as target:
                    shutil.copyfileobj(source, target, length=65536)
                if path.stat().st_size != member.size:
                    raise ValueError("Incomplete recovered file")
        except BaseException:
            shutil.rmtree(destination)
            raise
    return len(files)

def verify_restore(bundle, destination, commit):
    bundle, destination = Path(bundle), Path(destination)
    # The caller must independently verify provenance before calling this function.
    for name in ("SHA256SUMS", "crypto-evidence/merkle.json"):
        path = bundle / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("Invalid evidence file")
    count = restore_tar(bundle / "portal.tar", destination)
    try:
        if manifest(destination) != (bundle / "SHA256SUMS").read_text():
            raise ValueError("Recovery manifest mismatch")
        verify(destination, json.loads((bundle / "crypto-evidence/merkle.json").read_text()), commit)
    except BaseException:
        shutil.rmtree(destination)
        raise
    return count

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("bundle", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("commit")
    a = p.parse_args()
    print("Restored and verified public files:", verify_restore(a.bundle, a.destination, a.commit))
