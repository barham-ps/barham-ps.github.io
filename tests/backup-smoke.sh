#!/usr/bin/env bash
set -euo pipefail
umask 077
script=scripts/backup-encrypt.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Synthetic backup test <test@example.invalid>' rsa2048 encr 1d >/dev/null 2>&1
fingerprint=$(gpg --batch --with-colons --list-keys | awk -F: '$1=="fpr" {print $10;exit}')
printf 'synthetic test data only\n' >"$work/input"
bash "$script" "$work/input" "$work/backup.gpg" "$fingerprint"
gpg --batch --decrypt "$work/backup.gpg" | cmp - "$work/input"
if bash "$script" "$work/input" "$work/backup.gpg" "$fingerprint"; then
	echo 'Existing archive was overwritten' >&2
	exit 1
fi
encrypted=$(sha256sum <"$work/backup.gpg" | cut -d ' ' -f 1)
plaintext=$(sha256sum <"$work/input" | cut -d ' ' -f 1)
restore=scripts/backup-verify-restore.sh
bash "$restore" "$work/backup.gpg" "$work/recovered" "$encrypted" "$plaintext"
cmp "$work/recovered" "$work/input"
bad=$(printf '%064d' 0)
if bash "$restore" "$work/backup.gpg" "$work/wrong" "$encrypted" "$bad"; then exit 1; fi
test ! -e "$work/wrong"
if bash "$restore" "$work/backup.gpg" "$work/wrong" "$bad" "$plaintext"; then exit 1; fi
test ! -e "$work/wrong"
if bash "$restore" "$work/backup.gpg" "$work/recovered" "$encrypted" "$plaintext"; then exit 1; fi
cp "$work/backup.gpg" "$work/tampered.gpg"; printf 'x' >> "$work/tampered.gpg"
if bash "$restore" "$work/tampered.gpg" "$work/wrong" "$encrypted" "$plaintext"; then exit 1; fi
test ! -e "$work/wrong"
echo 'Synthetic encryption, recovery, ciphertext/plaintext hash rejection and overwrite protection passed.'
