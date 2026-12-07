#!/usr/bin/env bash
# No secrets, production access, or external reports. Use a fresh hosted runner.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
download() {
  local url=$1 digest=$2 dest=$3
  curl --fail --silent --show-error --location --retry 2 --max-time 180 "$url" -o "$dest"
  printf '%s  %s\n' "$digest" "$dest" | sha256sum --check --status
}
archive() {
  local url=$1 digest=$2 tool=$3
  mkdir "$work/$tool"
  download "$url" "$digest" "$work/$tool.tar.gz"
  tar -xzf "$work/$tool.tar.gz" -C "$work/$tool"
  local executable
  executable=$(find "$work/$tool" -type f -name "$tool" -print -quit)
  test -n "$executable"
  install -m 700 "$executable" "$work/bin/$tool"
}
mkdir "$work/bin"
export PATH="$work/bin:$PATH"
report() {
  printf '%s\n' "$1" | tee -a "$GITHUB_STEP_SUMMARY"
}
case "$1" in
ci)
  archive https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz 3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43 zizmor
  zizmor --version
  zizmor --offline --format=json --no-exit-codes .github/ > "$work/zizmor.json" 2>"$work/zizmor.stderr"
  python3 - "$work/zizmor.json" <<'PY'
import json, os, sys
rows = json.load(open(sys.argv[1]))
assert isinstance(rows, list)
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
    print(f"Zizmor: {len(rows)} findings; review required if nonzero.", file=f)
print(f"Zizmor: {len(rows)} findings (advisory)")
from collections import Counter
import re
categories=Counter(str(row.get("ident", row.get("rule", "unknown"))) for row in rows)
for kind, count in sorted(categories.items()):
    if re.fullmatch(r"[a-zA-Z0-9_-]{1,100}",kind):
        print(f"Zizmor category: {kind}: {count}")
PY
  archive https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 actionlint
  actionlint -version
  code=0
  actionlint -no-color -format '{{json .}}' > "$work/actionlint.json" 2>"$work/actionlint.stderr" || code=$?
  case "$code" in 0|1) ;; *) exit "$code";; esac
  python3 - "$work/actionlint.json" "$code" <<'PY'
import json, os, sys
raw = open(sys.argv[1]).read().strip()
rows = (json.loads(raw) or []) if raw else []
assert isinstance(rows, list)
assert int(sys.argv[2]) == 0 or rows, "Actionlint failed without diagnostics"
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
    print(f"Actionlint: {len(rows)} findings; review required if nonzero.", file=f)
print(f"Actionlint: {len(rows)} findings (advisory)")
import re
for row in rows:
    path=str(row.get("filepath",""))
    kind=str(row.get("kind",""))
    line=row.get("line")
    if re.fullmatch(r"\.github/workflows/[a-zA-Z0-9_.-]+\.ya?ml",path) and re.fullmatch(r"[a-zA-Z0-9_-]{1,80}",kind) and isinstance(line,int):
        print(f"Actionlint category: {path}:{line}: {kind}")
PY
  ;;
dependencies)
  mkdir "$work/npm"
  (cd "$work/npm"; npm init -y >/dev/null; npm install --package-lock-only --ignore-scripts --no-audit --save-exact @supabase/supabase-js@2.119.2 qrcodejs@1.0.0)
  download https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64 fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 "$work/bin/osv-scanner"
  chmod 700 "$work/bin/osv-scanner"
  osv-scanner --version
  code=0
  osv-scanner scan source --lockfile="$work/npm/package-lock.json" --format=json > "$work/osv.json" 2>"$work/osv.stderr" || code=$?
  case "$code" in 0|1) ;; *) exit "$code";; esac
  python3 - "$work/osv.json" "$code" <<'PY'
import json, os, sys
data=json.load(open(sys.argv[1]))
assert isinstance(data.get("results"), list)
packages=[p for r in data["results"] for p in r.get("packages", [])]
count=sum(len(p.get("vulnerabilities", [])) for p in packages)
assert int(sys.argv[2]) == 0 or count, "OSV failed without findings"
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
    print(f"OSV-Scanner: {count} vulnerability records; review required if nonzero.", file=f)
print(f"OSV-Scanner: {count} vulnerability records (advisory)")
PY
  archive https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b syft
  export SYFT_CHECK_FOR_APP_UPDATE=false
  syft version
  syft scan "dir:$work/npm" -o cyclonedx-json > "$work/sbom.json"
  python3 - "$work/sbom.json" <<'PY'
import json, os, sys
s=json.load(open(sys.argv[1]))
assert s["bomFormat"]=="CycloneDX" and s.get("components")
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
    print(f"Syft: {len(s['components'])} components in independent SBOM.", file=f)
print(f"Syft: {len(s['components'])} components")
PY
  mkdir -p "$RUNNER_TEMP/free-security-public"
  cp "$work/sbom.json" "$RUNNER_TEMP/free-security-public/sbom.json"
  archive https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538 grype
  export GRYPE_CHECK_FOR_APP_UPDATE=false
  grype version
  grype "sbom:$work/sbom.json" -o json > "$work/grype.json" 2>"$work/grype.stderr"
  python3 - "$work/grype.json" <<'PY'
import json, os, sys
s=json.load(open(sys.argv[1]))
assert isinstance(s.get("matches"), list)
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
    print(f"Grype: {len(s['matches'])} vulnerability matches; review required if nonzero.", file=f)
print(f"Grype: {len(s['matches'])} matches (advisory)")
PY
  ;;
semgrep)
  python3 -m venv "$work/venv"
  "$work/venv/bin/pip" --disable-pip-version-check install --quiet semgrep==1.188.0
  export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
  cat > "$work/rules.yml" <<'YAML'
rules:
  - id: portal-dynamic-execution
    languages: [javascript, typescript]
    message: Review dynamic JavaScript execution.
    severity: WARNING
    pattern-either:
      - pattern: eval(...)
      - pattern: new Function(...)
  - id: portal-shell-injection-review
    languages: [python]
    message: Review subprocess with shell enabled.
    severity: WARNING
    pattern: subprocess.$F(..., shell=True, ...)
YAML
  mkdir "$work/fixture"
  printf 'eval(userInput);\n' > "$work/fixture/example.js"
  "$work/venv/bin/semgrep" scan --metrics=off --disable-version-check --config "$work/rules.yml" --json "$work/fixture" > "$work/fixture.json" 2>"$work/fixture.stderr"
  python3 -c 'import json,sys; assert len(json.load(open(sys.argv[1]))["results"])==1' "$work/fixture.json"
  "$work/venv/bin/semgrep" scan --metrics=off --disable-version-check --config "$work/rules.yml" --exclude lib --exclude dist --json . > "$work/semgrep.json" 2>"$work/semgrep.stderr"
  python3 - "$work/semgrep.json" <<'PY'
import json, os, sys
s=json.load(open(sys.argv[1]))
assert isinstance(s.get("results"), list)
assert not s.get("errors"), "Semgrep reported scan errors"
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
    print(f"Semgrep CE (two targeted local rules): {len(s['results'])} findings; review required if nonzero.", file=f)
print(f"Semgrep CE: {len(s['results'])} findings (advisory)")
PY
  ;;
recovery)
  download https://github.com/restic/restic/releases/download/v0.20.0/restic_0.20.0_linux_amd64.bz2 0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7 "$work/restic.bz2"
  bzip2 -dc "$work/restic.bz2" > "$work/bin/restic"
  chmod 700 "$work/bin/restic"
  restic version
  export RESTIC_REPOSITORY="$work/repository" RESTIC_PASSWORD_FILE="$work/password"
  openssl rand -hex 32 > "$RESTIC_PASSWORD_FILE"
  mkdir "$work/source"
  printf 'synthetic recovery fixture\n' > "$work/source/fixture.txt"
  restic init >/dev/null
  (cd "$work/source"; restic backup fixture.txt >/dev/null)
  restic check --read-data >/dev/null
  restic restore latest --target "$work/restore" >/dev/null
  cmp "$work/source/fixture.txt" "$work/restore/fixture.txt"
  report "Restic: encrypted ephemeral repository, integrity check, and byte-identical synthetic restoration passed. Not an offsite production backup."
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends yara
  yara --version
  cat > "$work/rules.yar" <<'YARA'
rule PortalSyntheticMalwareMarker {
  strings:
    $marker = "PORTAL_CI_SYNTHETIC_MALWARE_MARKER_2026"
  condition:
    $marker
}
YARA
  printf 'PORTAL_CI_SYNTHETIC_MALWARE_MARKER_2026\n' > "$work/positive"
  printf 'safe synthetic fixture\n' > "$work/negative"
  test "$(yara "$work/rules.yar" "$work/positive" | wc -l)" -eq 1
  test "$(yara "$work/rules.yar" "$work/negative" | wc -l)" -eq 0
  sh scripts/build-pages.sh
  yara -r "$work/rules.yar" dist > "$work/yara.txt"
  test ! -s "$work/yara.txt"
  report "YARA: positive and negative synthetic controls passed; public build checked for the test signature. This is not a full malware ruleset."
  ;;
nikto)
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends libxml-writer-perl libnet-ssleay-perl libio-socket-ssl-perl
  perl -MXML::Writer -e 1
  git init -q "$work/nikto"
  git -C "$work/nikto" fetch --depth=1 https://github.com/sullo/nikto.git d201dac320fc5187eac75e723dd07a716196ec5a
  git -C "$work/nikto" checkout --detach FETCH_HEAD
  test "$(git -C "$work/nikto" rev-parse HEAD)" = d201dac320fc5187eac75e723dd07a716196ec5a
  sh scripts/build-pages.sh
  python3 -m http.server 18765 --bind 127.0.0.1 --directory dist > "$work/http.log" 2>&1 &
  server=$!
  trap 'kill "$server" 2>/dev/null || true; rm -rf -- "$work"' EXIT
  for i in $(seq 1 20); do
    if curl -fsS http://127.0.0.1:18765/ -o /dev/null; then break; fi
    sleep 1
  done
  curl -fsS http://127.0.0.1:18765/ -o /dev/null
  if ! (cd "$work/nikto/program"; perl nikto.pl -h http://127.0.0.1:18765 -nointeractive -maxtime 90s -output "$work/nikto.json" -Format json > "$work/nikto.log" 2>&1); then
    # Only classify known diagnostics, never output scanner report content.
    if grep -q 'Required module not found' "$work/nikto.log"; then
      echo 'Nikto required module missing' >&2
    elif grep -q 'Could not find a valid nikto config' "$work/nikto.log"; then
      echo 'Nikto configuration missing' >&2
    else
      echo 'Nikto scanner execution failed (unpublished log)' >&2
    fi
    exit 1
  fi
  python3 - "$work/nikto.json" <<'PY'
import json, os, sys
s=json.load(open(sys.argv[1]))
assert isinstance(s, (list,dict)) and s
with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
    print("Nikto: bounded scan of loopback-only isolated static build completed; findings require review, not production penetration testing.", file=f)
print("Nikto: isolated report generated (advisory)")
PY
  ;;
sign)
  download https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 "$work/bin/cosign"
  chmod 700 "$work/bin/cosign"
  cosign version
  test "$GITHUB_REF" = refs/heads/main
  sh scripts/build-pages.sh
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf "$work/public.tar" -C dist .
  mkdir -p "$RUNNER_TEMP/cosign-evidence"
  sha256sum "$work/public.tar" | cut -d' ' -f1 > "$RUNNER_TEMP/cosign-evidence/public-release.sha256"
  cosign sign-blob --yes --bundle "$RUNNER_TEMP/cosign-evidence/release.sigstore.json" "$RUNNER_TEMP/cosign-evidence/public-release.sha256"
  cosign verify-blob --bundle "$RUNNER_TEMP/cosign-evidence/release.sigstore.json" --certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/free-security.yml@refs/heads/main" --certificate-oidc-issuer https://token.actions.githubusercontent.com "$RUNNER_TEMP/cosign-evidence/public-release.sha256"
  report "Cosign: signed public release digest verified against main workflow OIDC identity."
  ;;
*) exit 2;;
esac
