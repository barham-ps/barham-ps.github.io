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
# Explicit allowlist: require both signatures; never silently downgrade.
cp "$receipt" "$work/altered"
printf '\n' >> "$work/altered"
sign_and_verify() {
  local algorithm=$1 prefix=$2
  openssl genpkey -algorithm "$algorithm" -out "$work/$prefix.pem"
  openssl pkey -in "$work/$prefix.pem" -pubout -out "$out/$prefix-public.pem"
  openssl pkeyutl -sign -rawin -inkey "$work/$prefix.pem" -in "$receipt" -out "$out/$prefix-signature.bin"
  openssl pkeyutl -verify -rawin -pubin -inkey "$out/$prefix-public.pem" -in "$receipt" -sigfile "$out/$prefix-signature.bin"
  if openssl pkeyutl -verify -rawin -pubin -inkey "$out/$prefix-public.pem" -in "$work/altered" -sigfile "$out/$prefix-signature.bin" >/dev/null 2>&1; then
    echo 'ERROR: altered receipt accepted' >&2; exit 1
  fi
  openssl genpkey -algorithm "$algorithm" -out "$work/wrong.pem"
  openssl pkey -in "$work/wrong.pem" -pubout -out "$work/wrong-public.pem"
  if openssl pkeyutl -verify -rawin -pubin -inkey "$work/wrong-public.pem" -in "$receipt" -sigfile "$out/$prefix-signature.bin" >/dev/null 2>&1; then
    echo 'ERROR: wrong key accepted' >&2; exit 1
  fi
  echo "$algorithm signature verified; altered receipt and wrong key rejected."
}
sign_and_verify SLH-DSA-SHA2-128s slh
sign_and_verify ML-DSA-65 ml
