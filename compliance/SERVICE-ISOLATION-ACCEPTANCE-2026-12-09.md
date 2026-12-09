# Service isolation acceptance ledger — 2026-12-09

This change enforces outbound SIEM payload minimization and exact collector destination at the Worker boundary, before quotas/network access. Existing TLS and token authentication remain unchanged; no secret values are added. Production needs the exact existing collector URL and a canonical 64-character lowercase hex token. The collector already requires this token format. A green PR check alone is not proof of deployment.

| Control | Closure evidence required |
|---|---|
| Zero Trust | Distinct workload identities and credentials, per-service allow/deny tests; eliminate shared database service-role access through restricted roles and a staged migration. |
| Microsegmentation | Independent execution/administrative boundaries and verified cross-segment deny tests; private bindings alone are not physical separation. |
| HSM | Provider hardware-backed non-exportable key attestation and successful sign/verify/rotation; no software simulation. |
| PAM | Separate named administrators, temporary scoped grants, MFA, independent approval, session and revocation evidence. |
| XDR | Authenticated correlation of real endpoint, network, service and identity signals with tested response; SIEM alone does not qualify. |
| mTLS | Issued service certificates, provider binding, verifier-side enforcement, rejection without certificate or with wrong identity, rotation and revocation. |
| DLP | This PR protects Worker-to-SIEM egress; inventory and enforce all other channels independently with synthetic canaries. |
| PQC | Existing ML-KEM application-layer path is scoped; verify negotiated hybrid/PQ protection for each actual runtime path, authentication and managed provider hops; no fallback claim without evidence. |

No production infrastructure, billing, certificate or key changes are made by this PR. Do not disable existing monitoring or bypass branch protection to achieve a green result. Verify release-gate, deployment and fresh authenticated SIEM heartbeat after merge; roll back the release if an expected heartbeat is rejected. Never publish secrets, member records or raw security logs in evidence.
