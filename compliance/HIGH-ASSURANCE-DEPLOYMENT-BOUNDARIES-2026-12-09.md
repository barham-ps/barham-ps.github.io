# High assurance deployment boundaries — 2026-12-09

The public portal uses managed Pages, Workers and Supabase; there is no authorized independent compute host or hardware-backed key provider in the current connector environment. Do not treat repository controls as accreditation.

## Evidence and deployment decisions
- Workload identity: dedicated database capability exists, NOLOGIN, no direct table access. Cutover requires a separately provisioned credential and runtime negative tests. Do not revoke service_role until all consumers are migrated.
- mTLS: requires a real certificate binding, independent issuing CA, receiver enforcement, expiry and revocation tests. Do not publish private keys. Cloudflare Workers outbound mTLS has limitations for proxied destinations.
- HSM, hardware root of trust, remote attestation, TEE and confidential computing: require provider attestation and key custody evidence. Software emulation is not hardware evidence.
- PAM/JIT/JEA, split knowledge, threshold crypto and independent trust domains: require independent named approvers, short-lived credentials and separately controlled infrastructure. GitHub branch protection is not PAM.
- Wazuh XDR/EDR, NDR, UEBA, CTI, ITDR, DSPM, CSPM, CWPP, CNAPP, BAS, CTEM and RASP: require real enrolled sources/agents, reviewed scoped telemetry and alert/response tests. Existing SIEM and edge canaries are narrower controls.
- Air gap/data diode/cross-domain solutions: physical controls are not deployable to a public managed site. Only consider for separate offline classified data domains; avoid changing public portal availability.
- WORM and independent backup: verify independent immutable retention and actual restore. Release artifacts and append-only database triggers are not independent WORM.
- Immutable infrastructure, memory safety, moving target defense, deception, dual encryption and formal verification: assess concrete trust boundaries; existing release gates and edge decoys do not establish full coverage. Avoid unreviewed moving-target changes that break origin-bound passkeys or recovery.
- PQC: public hybrid TLS probes cannot establish runtime service sessions or provider-internal connections. The full-scope mode must fail absent verified evidence. No secrets or personal data are sent by the probe.

Standards targets (not certifications): NIST SP 800-53 High, 800-160 v2 r1, 800-207/207A; FIPS 140-3, 203/204/205; NSA CSfC where applicable; ISO 27001/27701/22301; OWASP ASVS Level 3. Independent scope and assessment are required.
