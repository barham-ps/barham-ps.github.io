#!/usr/bin/env bash
# Per-build ephemeral NIST-standard key. Trust identity comes from the independent
# GitHub artifact attestation of the receipt, signature and public key together.
set -euo pipefail
umask 077
mode=sign
if [[ ${1:-} == --verify ]]; then mode=verify; shift; fi
receipt=${1:?receipt}
out=${2:?output directory}
[[ $# == 2 ]]
test -f "$receipt" && test ! -L "$receipt"
test -d "$out" && test ! -L "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# Versioned release profile. A future algorithm transition requires a reviewed
# profile change, not a mutable user/environment option or silent fallback.
printf '%s\n' 'profile=barham-pqc-v1' 'required=SLH-DSA-SHA2-128s,ML-DSA-65' > "$work/profile"
verify_bundle() {
  cmp -s "$work/profile" "$out/signature-policy.txt" || { echo 'Unapproved signature profile' >&2; return 1; }
  local algorithm prefix key_signature
  for pair in SLH-DSA-SHA2-128s:slh ML-DSA-65:ml; do
    algorithm=${pair%:*}; prefix=${pair#*:}
    [[ -f "$out/$prefix-public.pem" && ! -L "$out/$prefix-public.pem" && -f "$out/$prefix-signature.bin" && ! -L "$out/$prefix-signature.bin" ]] || return 1
    key_signature=$(openssl pkey -pubin -in "$out/$prefix-public.pem" -text -noout) || return 1
    [[ "${key_signature%%$'\n'*}" == "$algorithm Public-Key:" ]] || return 1
    openssl pkeyutl -verify -rawin -pubin -inkey "$out/$prefix-public.pem" -in "$receipt" -sigfile "$out/$prefix-signature.bin" || return 1
  done
}
if [[ "$mode" == verify ]]; then verify_bundle; exit; fi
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

cp "$work/profile" "$out/signature-policy.txt"
verify_bundle
