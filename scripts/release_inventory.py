#!/usr/bin/env python3
"""Deterministic SHA-256 manifest for every allowlisted public release artifact."""
import hashlib
import sys
from pathlib import Path
from validate_public_build import ALLOWED, validate

def manifest(root):
    root = Path(root)
    validate(root)
    return "".join(f"{hashlib.sha256((root / p).read_bytes()).hexdigest()}  {p}\n" for p in sorted(ALLOWED))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: release_inventory.py DIST")
    sys.stdout.write(manifest(sys.argv[1]))
