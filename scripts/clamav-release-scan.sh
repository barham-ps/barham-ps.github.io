#!/usr/bin/env bash
# Scan only the current public build. No private assets, production credentials, or sample uploads.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/db"
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends clamav clamav-freshclam
# Use a private signature directory and the official signed signature update mechanism.
cat > "$work/freshclam.conf" <<CONF
DatabaseDirectory $work/db
DatabaseOwner $(id -un)
DatabaseMirror database.clamav.net
Foreground yes
ConnectTimeout 30
ReceiveTimeout 180
MaxAttempts 2
CONF
timeout 8m freshclam --config-file="$work/freshclam.conf" --stdout > "$work/freshclam.log" 2>&1 || {
  echo "ClamAV signature update failed; no passing result is issued." >&2
  exit 1
}
test -s "$work/db/main.cvd" || test -s "$work/db/main.cld"
test -s "$work/db/daily.cvd" || test -s "$work/db/daily.cld"
clamscan --database="$work/db" --version
# EICAR is a harmless standardized test marker, generated outside the public build.
# Split the literal so repository source is not itself detected as the fixture.
printf '%s%s\n' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$work/eicar.com"
# The EICAR specification expects exactly 68 bytes (optional trailing newline omitted).
truncate -s 68 "$work/eicar.com"
printf 'synthetic clean fixture\n' > "$work/clean.txt"
exitcode=0
clamscan --database="$work/db" --no-summary "$work/eicar.com" >"$work/eicar.log" 2>&1 || exitcode=$?
test "$exitcode" -eq 1
grep -Eq 'Eicar|EICAR' "$work/eicar.log"
clamscan --database="$work/db" --no-summary "$work/clean.txt" >/dev/null
sh scripts/build-pages.sh
test -d dist
python3 - <<'PY'
from pathlib import Path
root = Path("dist")
files = [p for p in root.rglob("*") if p.is_file()]
assert files, "empty build"
assert not any(p.is_symlink() for p in root.rglob("*")), "symlink in build"
assert all(p.stat().st_size <= 100 * 1024 * 1024 for p in files), "file exceeds scan limit"
print(f"Build inventory: {len(files)} files")
PY
# No quarantine/deletion and no filenames printed: report only the result.
code=0
clamscan --database="$work/db" --recursive --infected --no-summary --follow-dir-symlinks=0 --follow-file-symlinks=0 --max-filesize=100M --max-scansize=400M --alert-exceeds-max=yes dist > "$work/build-scan.log" 2>&1 || code=$?
case "$code" in
  0) echo 'ClamAV: fresh signatures, EICAR positive control, clean control, and public build scan passed.' | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}";;
  1) echo 'ClamAV: detection or scan limit reached; do not release until reviewed.' >&2; exit 1;;
  *) echo 'ClamAV: scanner error; no passing result is issued.' >&2; exit "$code";;
esac
