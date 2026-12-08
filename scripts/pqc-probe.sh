#!/usr/bin/env bash
# Synthetic local capability probe only. OpenSSL 3.5+ may support standardized algorithms.
# Does not prove production TLS negotiation or validate a cryptographic module.
set -euo pipefail
openssl version
openssl list -kem-algorithms | grep -i 'ML-KEM-1024'
openssl list -signature-algorithms | grep -i 'ML-DSA-87'
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
printf 'synthetic portal cryptographic capability test\n' > "$work/msg"
openssl genpkey -algorithm ML-DSA-87 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem"
openssl pkeyutl -sign -rawin -inkey "$work/key.pem" -in "$work/msg" -out "$work/sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$work/pub.pem" -in "$work/msg" -sigfile "$work/sig"
printf 'tampered synthetic message\n' > "$work/tampered"
if openssl pkeyutl -verify -rawin -pubin -inkey "$work/pub.pem" -in "$work/tampered" -sigfile "$work/sig" >/dev/null 2>&1; then
  echo 'ERROR: modified message was accepted' >&2; exit 1
fi
openssl genpkey -algorithm ML-KEM-1024 -out "$work/kem.pem"
openssl pkey -in "$work/kem.pem" -pubout -out "$work/kem.pub"
openssl pkeyutl -encap -pubin -inkey "$work/kem.pub" -out "$work/ciphertext" -secret "$work/shared-a"
openssl pkeyutl -decap -inkey "$work/kem.pem" -in "$work/ciphertext" -secret "$work/shared-b"
cmp -s "$work/shared-a" "$work/shared-b"
# ML-KEM uses implicit rejection: tampering must not recover the original secret.
python3 - "$work/ciphertext" "$work/modified" <<'PYTHON'
import sys
from pathlib import Path
buf=bytearray(Path(sys.argv[1]).read_bytes())
assert len(buf)==1568
buf[0]^=1
Path(sys.argv[2]).write_bytes(buf)
PYTHON
openssl pkeyutl -decap -inkey "$work/kem.pem" -in "$work/modified" -secret "$work/shared-modified"
if cmp -s "$work/shared-a" "$work/shared-modified"; then
  echo 'ERROR: modified encapsulation produced the original secret' >&2; exit 1
fi
openssl genpkey -algorithm ML-KEM-1024 -out "$work/wrong-kem.pem"
openssl pkeyutl -decap -inkey "$work/wrong-kem.pem" -in "$work/ciphertext" -secret "$work/shared-wrong"
if cmp -s "$work/shared-a" "$work/shared-wrong"; then
  echo 'ERROR: wrong key recovered original secret' >&2; exit 1
fi
test "$(wc -c < "$work/shared-a")" -eq 32
echo 'PASS: ML-KEM-1024 round trip; ML-DSA-87 signed and rejected altered synthetic data. Production TLS and stored data are separate evidence.'
