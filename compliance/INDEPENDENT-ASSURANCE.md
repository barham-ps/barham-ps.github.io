# Independent assurance: operational boundary and evidence

This is defensive source code, not a certification or proof of hardware, independent human custody or production recovery. No keys, identities, private logs, backup data or signed evidence are to be stored in this public repository.

## Release and recovery approval
The offline verifier expects a private trust directory containing `trust.json`, an object with exactly the role keys `release_owner` and `independent_security_reviewer`, each set to the independently verified SHA-256 fingerprint of that role's Ed25519 SPKI DER public key. The corresponding public PEM files are named after each role. Enroll each key through a different custodian; verify fingerprints over another trusted channel. The verifier rejects repeated fingerprints, unknown roles, altered signatures, expired approvals, wrong purpose, commit or digest. It cannot establish that distinct persons possess distinct keys.

Use a private evidence bundle with a canonical (sorted keys, no whitespace, UTF-8) approval.json containing schema=1, purpose (release, recovery or human-security-review), exact 40-hex commit, exact SHA-256 digest, UTC issued_at/expires_at (YYYY-MM-DDTHH:MM:SSZ), decision="approve". Both independent custodians must sign precisely those bytes with Ed25519. Each signature is 64 raw bytes and stored as the corresponding role's .sig file. Run:
```
python3 scripts/independent_approval.py PRIVATE_BUNDLE PRIVATE_TRUST COMMIT DIGEST release
```
Use a trusted offline workstation and obtain the expected commit and digest independently from the approved artifact. Never use a key created by an untrusted PR as a trust anchor. Signing can be performed inside a compatible external key manager or hardware device; this verifier does not provision an HSM or keys. The tests create ephemeral software keys solely for synthetic positive/negative controls.

This is an offline fail-closed verifier, not yet a required GitHub approval gate. To enforce native independent approval, an administrator must configure two authorized independent reviewers and a required-review ruleset, dismiss stale approvals, require approval of the latest push and prevent bypass. Verify that enough distinct collaborators exist before enabling to avoid lockout. Do not self-approve or simulate an independent human.

## Security correlation
The read-only security signal matrix validates twelve named check results for an exact commit using provider app IDs. Missing, failed, incomplete or pending evidence is not a pass. It correlates GitHub workflow evidence and Cloudflare build checks; network/IDS labs and malware scanning are not endpoint agents or continuously deployed NDR. Separate existing private SIEM, permission-integrity and heartbeat checks provide runtime telemetry. A genuine XDR deployment needs enrolled endpoint agents, network telemetry access, a collector and authorized operators; the code cannot create those in serverless shared infrastructure.

## Git history
Complete-history Gitleaks and object integrity checks are nondestructive. Do not force-push a history rewrite without a specific confirmed secret, credential revocation, protected archival copy and a coordinated owner-approved migration. History rewriting does not revoke a leaked secret and does not remove copies from forks or caches.

## Independent recovery
Keep a private recovery folder containing only inventory.json and reviewed .gpg archive files. Its manifest is JSON object with schema=1 and files array, each record containing name, kind (database/storage), bytes and sha256. Both kinds are required. Sign SHA-256 of the exact inventory bytes under purpose recovery. Run:
```
python3 scripts/recovery_inventory.py PRIVATE_RECOVERY COMMIT PRIVATE_TRUST PRIVATE_BUNDLE
```
This verifies encrypted archive *inventory and bytes*, not encryption, completeness of a production export, data recovery or recovery-time objectives. Use the existing GPG backup tools to verify encryption and independently decrypt into protected storage. Restore into a designated isolated project with no outbound production email or webhooks. Verify RLS, Auth, object counts and hashes, and application behavior. Keep evidence private and never publish real data in a CI artifact.

## Independent human exercise
A security reviewer uninvolved in the change should perform a scoped test on an isolated preview with synthetic accounts and records. Exercise cross-account reads/writes, role escalation, MFA/recovery, session expiry, storage authorization, upload quarantine, release gates, logging privacy and restoration. Record version, scope, methods, redacted evidence, residual findings, remediation and retest. Sign its private evidence digest with purpose human-security-review. A passing automated test or a signature from a locally generated test key is not an independent human test.
