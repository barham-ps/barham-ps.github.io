#!/usr/bin/env bash
# Explicit TLS 1.3 hybrid-only handshake. No credentials, no application data.
set -euo pipefail
openssl version
if ! openssl list -tls-groups | grep -qi X25519MLKEM768; then echo 'Hybrid TLS group unavailable; no evidence'; exit 1; fi
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
failed=0
coverage_failed=0
strict=${PQC_COMPLETE_COVERAGE:-0}
[[ "$strict" == 0 || "$strict" == 1 ]] || exit 2
probe() {
  local host=$1 group=$2 wait=$3
  if timeout "$wait" openssl s_client -connect "$host:443" -servername "$host" -verify_hostname "$host" -verify_return_error -tls1_3 -groups "$group" -brief </dev/null >"$work/out" 2>&1 && grep -Eqi "^Negotiated TLS1\\.3 group: $group[[:space:]]*$|^Peer temporary key: $group([[:space:],]|$)|^Server Temp Key: $group([[:space:],]|$)" "$work/out" && grep -Eqi '^Verification: OK[[:space:]]*$' "$work/out"; then
    printf '%s\n' "$host: TLS 1.3 $group certificate-verified handshake"
    return 0
  fi
  printf '%s\n' "$host: $group hybrid key agreement NOT verified"
  return 1
}
# Fail the evidence job if any of the four first-party HTTPS hostnames loses hybrid support.
for host in barham-ps.pages.dev barham-ps-github-io.m0had-b0rh0m.workers.dev; do probe "$host" X25519MLKEM768 25 || failed=1; done
# Independent providers are also mandatory first-party endpoints.
for host in barham-ps.github.io vfxxghfmkmgdqrczeowx.supabase.co; do probe "$host" X25519MLKEM768 25 || failed=1; done
# Credential-free TLS only, not actual runtime connections or provider-internal hops.
for host in api.telegram.org api.pwnedpasswords.com api.github.com accounts.google.com oauth2.googleapis.com gmail.googleapis.com challenges.cloudflare.com; do probe "$host" X25519MLKEM768 12 || coverage_failed=1; done
# Direct database endpoint from project metadata; never authenticate or query rows.
host=db.vfxxghfmkmgdqrczeowx.supabase.co
if timeout 20 openssl s_client -starttls postgres -connect "$host:5432" -servername "$host" -verify_hostname "$host" -verify_return_error -tls1_3 -groups X25519MLKEM768 -brief </dev/null >"$work/db" 2>&1 && grep -Eqi '^Negotiated TLS1\.3 group: X25519MLKEM768[[:space:]]*$|^Peer temporary key: X25519MLKEM768([[:space:],]|$)' "$work/db" && grep -Eqi '^Verification: OK[[:space:]]*$' "$work/db"; then
  echo 'Direct Postgres endpoint: hybrid handshake observed; no credentials sent'
else
  echo 'Direct Postgres endpoint: hybrid handshake NOT verified (network or server limitation)'
  coverage_failed=1
fi
# Stronger group availability is measured, not assumed or a substitute for the required baseline.
for group in SecP384r1MLKEM1024 X448MLKEM1024; do
  if ! openssl list -tls-groups | grep -qi "$group"; then
    echo "$group: probe client does not support group; production negotiation NOT verified"
    continue
  fi
  for host in barham-ps.pages.dev barham-ps-github-io.m0had-b0rh0m.workers.dev barham-ps.github.io vfxxghfmkmgdqrczeowx.supabase.co; do
    probe "$host" "$group" 15 || true
  done
done
# Do not promote external handshakes into evidence of actual workload sessions.
# Dynamic Make/AV endpoints, browser sessions and managed internal hops require
# authenticated provider/runtime evidence, not disclosure of secret endpoint URLs.
echo 'UNVERIFIED: configured Make webhook and private AV destination; browser and actual service sessions; provider-internal connections; post-quantum authentication.'
if [[ "$strict" == 1 ]]; then
  echo 'Full coverage is NOT verified: runtime/provider evidence is absent.'
  exit 1
fi
if [[ "$coverage_failed" == 1 ]]; then
  echo 'One or more external/database hybrid handshakes NOT verified.'
fi
exit "$failed"

