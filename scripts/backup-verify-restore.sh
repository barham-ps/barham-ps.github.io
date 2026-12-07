#!/usr/bin/env bash
# Owner-controlled encrypted workstation only. Trusted hashes must come from
# an independent private manifest, not from the archive's storage location.
set -euo pipefail
umask 077
if [[ $# -ne 4 ]]; then
  echo 'Usage: backup-verify-restore.sh ARCHIVE.gpg OUTPUT ENCRYPTED_SHA256 PLAINTEXT_SHA256' >&2; exit 2
fi
archive=$1 output=$2 encrypted=$3 plaintext=$4
[[ -f "$archive" && ! -L "$archive" && "$archive" == *.gpg && ! -e "$output" && ! -L "$output" ]] || exit 2
[[ "$encrypted" =~ ^[a-fA-F0-9]{64}$ && "$plaintext" =~ ^[a-fA-F0-9]{64}$ ]] || exit 2
digest() { sha256sum < "$1" | cut -d ' ' -f 1; }
[[ "$(digest "$archive")" == "${encrypted,,}" ]] || { echo 'Encrypted archive checksum mismatch' >&2; exit 1; }
work=$(mktemp -d -- "$(dirname -- "$output")/.backup-restore.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
# Snapshot verified ciphertext inside the private directory to avoid TOCTOU.
cp -- "$archive" "$work/archive.gpg"
[[ "$(digest "$work/archive.gpg")" == "${encrypted,,}" ]] || exit 1
gpg --output "$work/restored" --decrypt -- "$work/archive.gpg"
[[ -f "$work/restored" && "$(digest "$work/restored")" == "${plaintext,,}" ]] || { echo 'Recovered data checksum mismatch' >&2; exit 1; }
# Atomic publication, never overwrite an existing file.
ln -- "$work/restored" "$output"
echo 'Archive decryption and independent plaintext checksum verified. Database restore and application checks are still required.'
