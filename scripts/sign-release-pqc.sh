#!/usr/bin/env bash
# Per-build ephemeral NIST-standard key. Trust identity comes from the independent
# GitHub artifact attestation of the receipt, signature and public key together.
set -euo pipefail
umask 077
receipt=${1:?receipt}
out=${2:?output directory}
test -f "$receipt" && test ! -L "$receipt"
test -d "$out" && test ! -L "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$work/slh.pem"
openssl pkey -in "$work/slh.pem" -pubout -out "$out/slh-public.pem"
openssl pkeyutl -sign -rawin -inkey "$work/slh.pem" -in "$receipt" -out "$out/slh-signature.bin"
openssl pkeyutl -verify -rawin -pubin -inkey "$out/slh-public.pem" -in "$receipt" -sigfile "$out/slh-signature.bin"
cp "$receipt" "$work/altered"
printf '\n' >> "$work/altered"
if openssl pkeyutl -verify -rawin -pubin -inkey "$out/slh-public.pem" -in "$work/altered" -sigfile "$out/slh-signature.bin" >/dev/null 2>&1; then
  echo 'ERROR: altered receipt accepted' >&2
  exit 1
fi
echo 'SLH-DSA FIPS 205 release signature verified; altered receipt rejected.'
