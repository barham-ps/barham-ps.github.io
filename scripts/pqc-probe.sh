#!/usr/bin/env bash
# Synthetic local capability probe only. OpenSSL 3.5+ may support standardized algorithms.
# Does not prove production TLS negotiation or validate a cryptographic module.
set -euo pipefail
openssl version
openssl list -kem-algorithms | grep -i 'ML-KEM-768'
openssl list -signature-algorithms | grep -i 'ML-DSA-65'
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
printf 'synthetic portal cryptographic capability test\n' > "$work/msg"
openssl genpkey -algorithm ML-DSA-65 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem"
openssl pkeyutl -sign -rawin -inkey "$work/key.pem" -in "$work/msg" -out "$work/sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$work/pub.pem" -in "$work/msg" -sigfile "$work/sig"
printf 'tampered synthetic message\n' > "$work/tampered"
if openssl pkeyutl -verify -rawin -pubin -inkey "$work/pub.pem" -in "$work/tampered" -sigfile "$work/sig" >/dev/null 2>&1; then
  echo 'ERROR: modified message was accepted' >&2; exit 1
fi
openssl genpkey -algorithm ML-KEM-768 -out "$work/kem.pem"
openssl pkey -in "$work/kem.pem" -pubout -out "$work/kem.pub"
openssl pkeyutl -encap -pubin -inkey "$work/kem.pub" -out "$work/ciphertext" -secret "$work/shared-a"
openssl pkeyutl -decap -inkey "$work/kem.pem" -in "$work/ciphertext" -secret "$work/shared-b"
cmp -s "$work/shared-a" "$work/shared-b"
echo 'PASS: ML-KEM-768 round trip; ML-DSA-65 signed and rejected altered synthetic data. Production TLS and stored data are separate evidence.'
