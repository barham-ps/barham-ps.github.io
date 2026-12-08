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
test "$(wc -c < "$work/ciphertext")" -eq 1568
test "$(wc -c < "$work/shared-a")" -eq 32
openssl genpkey -algorithm ML-KEM-1024 -out "$work/wrong-kem.pem"
openssl pkeyutl -decap -inkey "$work/wrong-kem.pem" -in "$work/ciphertext" -secret "$work/wrong-secret"
if cmp -s "$work/shared-a" "$work/wrong-secret"; then echo 'ERROR: wrong key reproduced secret' >&2; exit 1; fi
# ML-KEM implicit rejection: valid-length altered ciphertext yields a different secret.
cp "$work/ciphertext" "$work/modified"
byte=$(od -An -tu1 -N1 "$work/modified")
printf '%b' "\\$(printf '%03o' "$((byte ^ 1))")" | dd of="$work/modified" bs=1 count=1 conv=notrunc status=none
openssl pkeyutl -decap -inkey "$work/kem.pem" -in "$work/modified" -secret "$work/modified-secret"
if cmp -s "$work/shared-a" "$work/modified-secret"; then echo 'ERROR: altered ciphertext reproduced secret' >&2; exit 1; fi
echo 'PASS: ML-KEM-1024 round trip; wrong key and altered ciphertext yield different secrets; ML-DSA-87 rejects altered synthetic data. Production TLS and stored data are separate evidence.'
