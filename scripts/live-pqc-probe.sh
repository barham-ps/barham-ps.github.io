#!/usr/bin/env bash
# Explicit TLS 1.3 hybrid-only handshake. No credentials, no application data.
set -euo pipefail
openssl version
if ! openssl list -tls-groups | grep -qi X25519MLKEM768; then echo 'Hybrid TLS group unavailable; no evidence'; exit 1; fi
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
failed=0
probe() {
  local host=$1 group=${2:-X25519MLKEM768}
  if timeout 25 openssl s_client -connect "$host:443" -servername "$host" -verify_hostname "$host" -verify_return_error -tls1_3 -groups "$group" -brief </dev/null >"$work/out" 2>&1 && grep -Eqi "^Negotiated TLS1\.3 group: ${group}[[:space:]]*$|^Peer temporary key: ${group}([[:space:],]|$)|^Server Temp Key: ${group}([[:space:],]|$)" "$work/out" && grep -Eqi '^Verification: OK[[:space:]]*$' "$work/out"; then
    printf '%s\n' "$host: TLS 1.3 $group certificate-verified handshake"
    return 0
  fi
  printf '%s\n' "$host: $group hybrid key agreement NOT verified"
  return 1
}
# Fail the Cloudflare evidence job if either required hostname is not verified.
for host in barham-ps.pages.dev barham-ps-github-io.m0had-b0rh0m.workers.dev; do probe "$host" || failed=1; done
# Independent providers, observed separately; no false claim of complete PQC.
for host in barham-ps.github.io vfxxghfmkmgdqrczeowx.supabase.co; do probe "$host" || true; done
# This is a separate observed capability, never inferred from the 768 result.
# Do not disable existing TLS compatibility merely to force a test group.
for group in X448MLKEM1024 SecP384r1MLKEM1024; do
  if openssl list -tls-groups | grep -qi "$group"; then
    for host in barham-ps.pages.dev barham-ps-github-io.m0had-b0rh0m.workers.dev barham-ps.github.io vfxxghfmkmgdqrczeowx.supabase.co; do
      probe "$host" "$group" || true
    done
  else
    printf '%s: local capability unavailable; not verified\n' "$group"
  fi
done
exit "$failed"

