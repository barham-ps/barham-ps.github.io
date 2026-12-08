# High-assurance control implementation and evidence boundary
Scope: public static portal, edge Worker/Pages, application authorization, database integrity, and release workflow. This is a gap register and technical target, not a certification, government authorization, or claim of equivalence to classified systems.

| Target | Existing or new technical evidence | Remaining independent evidence |
|---|---|---|
| NIST SP 800-53 Rev 5 / 800-53B High | AC/IA authorization and MFA regressions; AU append-only chain; SC/ SI edge controls and cryptography; CM/SR release provenance; CP recovery drills | Full tailored High baseline, assessment procedures, accountable owner, physical/personnel controls and external assessment |
| NIST CSF 2.0 | Govern policies, Identify inventory, Protect least privilege, Detect SIEM, Respond policy, Recover signed recovery inventory | Operational risk ownership, metrics and incident/recovery evidence |
| CISA Zero Trust Maturity Model | Auth/RLS, segregated assets, isolated previews, least privilege, monitor and rate limits | Device posture/EDR, enterprise identity lifecycle, network enforcement and maturity assessment |
| CNSA 2.0 target algorithms | ML-KEM-1024 and ML-DSA-87 tested through OpenSSL, dual release signatures | Provider transport/certificate coverage, approved cryptographic modules and procurement; not CNSA compliance |
| OWASP ASVS 5.0 Level 3 | Automated auth, access, browser and input regression, isolated ZAP lab | Every applicable L3 requirement independently assessed, including design and manual tests |
| ISO/IEC 27001:2022 | ISMS policy files, risk register, audit/readiness evidence | Operational ISMS, scope, statement of applicability, management review, independent accredited audit |
| HSM | External key custody verifier, offline keys; ephemeral CI test keys | Actual independently controlled hardware/KMS and validation |
| SOAR | scripts/soar_policy.py fail-closed decision; release workflow needs mandatory security gate; existing SIEM monitor | Independent operational alert destination, approved incident response and restoration |
| Supply chain | Full-history Gitleaks, dependency scanning, deterministic build, SHA-256 edge manifest, attested dual signatures | Independent artifact validation and signing custody |
| Audit | Restricted append-only DB digest chain and artifact attestations | External immutable independent storage and trusted timestamping; administrators could otherwise change state |
| WAF/bots | Worker route allowlist, rate limits, CAPTCHA, isolated WAF lab | Provider WAF/bot subscription/configuration verification |
| DLP | Public build whitelist and credential signatures; private data excluded from build; restricted DB grants | Data classification and endpoint/egress inspection, no blanket claim of full DLP |
| Red/Purple Team | Isolated attack regression and scanner labs | Independent human exercises, scope approval, findings and retest |
| Continuity | Multiple public hosting paths and synthetic recovery drills; encrypted recovery verifier | Real independent production DB/storage backup and restore, RPO/RTO |
| Honeypots | Decoy routes reject access and emit bounded fixed alerts | Independent decoy isolation and observed alert delivery |
| Formal verification | Exhaustive 729 states of bounded response-policy abstraction; tests assert fail-closed and non-destructive invariants | Proof of other critical components and provider semantics |
| PQC across data flows | See table below; tests and detectors do not establish live coverage | Provider and client negotiation, key storage, production transport and stored-data verification |
| Intelligence-level security | Defense-in-depth target; independent assurance required | No equivalence claim or classified-system accreditation |

## Cryptographic data flow inventory
| Flow | Current protection/evidence | Remaining |
|---|---|---|
| Public static TLS: Pages, Worker, GitHub Pages | TLS certificate and hybrid group probes | ML-KEM-1024 hybrid negotiated capability separately observed, not assumed; browser/certificate PQ signature coverage |
| Browser to database/API/Storage | TLS to provider, application auth/RLS | Provider TLS and at-rest key details; independent PQC verification |
| Provider internal links / backups | Provider-dependent; offline GPG encryption and signed inventory available | Independent production restore and quantum-resistant key wrapping not established |
| Application offline vault | AES-256-GCM with password-derived key | Not HSM; not production database E2E encryption |
| CI release integrity | Dual ML-DSA-87 + SLH-DSA signature, canonical commitment binding public archive, Merkle receipt and edge manifest; artifact provenance | Release private keys are ephemeral and public key identity relies on GitHub attestation; no independent HSM |
| SIEM and notifications | HTTPS with fixed destinations and aggregate events | Provider TLS group and key custody verified separately |

## Response policy
Run `python3 scripts/soar_policy.py --model-check` to verify all 3^6 states. Run `--signals PRIVATE_JSON` on a trusted workstation with exactly release_integrity, malware, data_loss, authorization, collector_liveness and recovery, each pass/fail/unknown. Missing evidence must be unknown; do not promote an automated or synthetic recovery test to production recovery. The output is an approved-action recommendation gate, not an autonomous destructive action. It rejects release eligibility on any nonpassing input and does not alter accounts, secrets, databases or production. Existing GitHub release gate blocks deployment when its actual checks fail.

## References
- https://csrc.nist.gov/pubs/sp/800/53/b/upd1/final
- https://www.nist.gov/cyberframework
- https://www.cisa.gov/resources-tools/resources/zero-trust-maturity-model
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final
- https://asvs.owasp.org/
- https://www.iso.org/standard/27001
