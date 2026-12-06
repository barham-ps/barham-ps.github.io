# Cybersecurity handbook traceability — 7 December 2026

Source: 60-page Barham-PS Cyber Defense Handbook, pp. 5–52. This register tracks every numbered technique and threat; it is not a certification, proof of activation, or a claim of 206 deployed controls. Status "source/partial" means a concrete repository candidate plus an explicit limitation, not independently verified deployment. "Provider/owner" needs configuration or evidence; "specialized/research" needs a threat model, resources, or a lab; "unverified" requires an applicability review. No real beneficiary data used for tests.

## 206 techniques

| ID | Page | Technology | Status | Evidence / acceptance gap |
|---:|---:|---|---|---|
| 1 | 5 | Post-Quantum Cryptography (PQC) | source/partial | scripts/pqc-probe.sh; scripts/sign-release-pqc.sh — evaluation only, no all-traffic claim |
| 2 | 5 | ML-KEM | source/partial | scripts/pqc-probe.sh — verify actual negotiated group |
| 3 | 5 | ML-DSA | source/partial | scripts/sign-release-pqc.sh — inspect signature workflow |
| 4 | 5 | SLH-DSA | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 5 | 5 | Hybrid Post-Quantum TLS | source/partial | scripts/pqc-probe.sh — provider TLS negotiation evidence needed |
| 6 | 5 | Fully Homomorphic Encryption (FHE) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 7 | 6 | Zero-Knowledge Proofs (ZKP) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 8 | 6 | Secure Multi-Party Computation (MPC) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 9 | 6 | Threshold Cryptography | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 10 | 6 | Attribute-Based Encryption (ABE) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 11 | 6 | Functional Encryption | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 12 | 6 | Format-Preserving Encryption | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 13 | 7 | Envelope Encryption | source/partial | database/family_identity_upgrade_v2.sql — field encryption exists; envelope key hierarchy not established |
| 14 | 7 | Forward Secrecy | source/partial | scripts/protocol_probe.sh — negotiated TLS evidence required |
| 15 | 7 | Crypto-Agility | source/partial | scripts/sign-release-pqc.sh; scripts/pqc-probe.sh — inventory and rotation tests still needed |
| 16 | 7 | Quantum Key Distribution (QKD) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 17 | 8 | Zero Trust Architecture | source/partial | database/member_mfa_production.sql; database/aegis_policy_verify.sql — partial identity boundary |
| 18 | 8 | Passkeys | source/partial | portal.js; provider authentication enrollment not verified |
| 19 | 8 | FIDO2 | source/partial | portal.js — FIDO2 support not demonstrated by code alone |
| 20 | 8 | WebAuthn | source/partial | portal.js — WebAuthn deployment and account test required |
| 21 | 8 | DBSC | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 22 | 8 | DPoP | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 23 | 9 | Continuous Authentication | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 24 | 9 | Adaptive Authentication | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 25 | 9 | Behavioral Biometrics | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 26 | 9 | Passwordless Authentication | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 27 | 9 | Just-in-Time Access (JIT) | source/partial | database/handbook_export_breaker.sql — operator breaker, not temporary grants |
| 28 | 9 | Just-Enough Access (JEA) | source/partial | database/aegis_policy_verify.sql — private schema least privilege |
| 29 | 10 | ABAC | source/partial | database/member_mfa_production.sql — role/assurance predicates, not general ABAC |
| 30 | 10 | ReBAC | unverified | No implementation evidence reviewed; require specific test before activation. |
| 31 | 10 | Mutual TLS (mTLS) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 32 | 10 | SPIFFE/SPIRE | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 33 | 10 | Continuous Access Evaluation | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 34 | 11 | WAF | source/partial | worker/pages-omega.mjs; worker/guard.mjs — application edge guard; managed WAF settings not verified |
| 35 | 11 | WAAP | source/partial | worker/guard.mjs — partial edge control, no full WAAP claim |
| 36 | 11 | RASP | source/partial | worker/guard.mjs — edge enforcement, not in-process RASP |
| 37 | 11 | Strict CSP | source/partial | _headers; HTML CSP; tests/security.test.cjs |
| 38 | 11 | Trusted Types | source/partial | _headers — report-only, not enforcement |
| 39 | 11 | Subresource Integrity (SRI) | source/partial | scripts/verify-sri.py; tests/security.test.cjs |
| 40 | 12 | HSTS | source/partial | _headers — provider response check required |
| 41 | 12 | COOP | source/partial | _headers |
| 42 | 12 | COEP | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 43 | 12 | CORP | source/partial | _headers |
| 44 | 12 | Fetch Metadata | source/partial | worker/guard.mjs — cross-site CSP report denial; broader request coverage pending |
| 45 | 12 | Permissions Policy | source/partial | _headers |
| 46 | 13 | Remote Browser Isolation | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 47 | 13 | HTTP Message Signatures | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 48 | 13 | Client-Side Security Monitoring | source/partial | worker/security-telemetry.mjs — CSP/aggregate events, Worker collector only |
| 49 | 13 | API Schema Validation | source/partial | database/family_identity_upgrade_v2.sql — registration constraints; full schema contract pending |
| 50 | 14 | Moving Target Defense (MTD) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 51 | 14 | Cyber Deception Technology | source/partial | worker/atomic-edge.mjs — bounded decoy |
| 52 | 14 | Self-Healing Security | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 53 | 14 | Cyber Digital Twins | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 54 | 14 | Honeypots | source/partial | worker/atomic-edge.mjs — synthetic path decoys only |
| 55 | 14 | Honeynets | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 56 | 15 | Honeytokens | source/partial | worker/atomic-edge.mjs — synthetic canary only |
| 57 | 15 | Canary Tokens | source/partial | worker/atomic-edge.mjs; tests/atomic.test.mjs |
| 58 | 15 | Adaptive Cyber Defense | source/partial | worker/omega-signal.mjs — aggregate fixed rules, no AI |
| 59 | 15 | Autonomous Cyber Defense | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 60 | 15 | Cyber Resilience Engineering | source/partial | tests/restore-drill.sh; scripts/backup-encrypt.sh |
| 61 | 15 | Security Circuit Breakers | source/partial | database/handbook_export_breaker.sql; worker/siem-breaker.mjs |
| 62 | 16 | Virtual Patching | unverified | No implementation evidence reviewed; require specific test before activation. |
| 63 | 16 | Runtime Policy Enforcement | source/partial | worker/pages-omega.mjs; tests/aegis-runtime.test.mjs |
| 64 | 16 | Automated Containment | source/partial | database/handbook_export_breaker.sql — manual authorized containment, not automatic |
| 65 | 16 | Dynamic Microsegmentation | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 66 | 16 | Deception-as-a-Service | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 67 | 16 | Immunity-Inspired Security | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 68 | 17 | N-Version Programming | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 69 | 18 | Agentic AI Security | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 70 | 18 | AI Security Agents | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 71 | 18 | Graph Neural Networks | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 72 | 18 | Federated Learning | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 73 | 18 | Adversarial ML Defense | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 74 | 18 | Predictive Threat Intelligence | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 75 | 19 | AI Anomaly Detection | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 76 | 19 | UEBA | source/partial | worker/omega-signal.mjs — aggregate counters only, not user profiling |
| 77 | 19 | AI-Assisted Threat Hunting | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 78 | 19 | Reinforcement Learning Defense | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 79 | 19 | LLM Security Gateway | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 80 | 19 | Prompt Injection Defense | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 81 | 20 | Model Integrity Verification | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 82 | 20 | Automated Reasoning | source/partial | database/aegis_policy_verify.sql; tests/aegis-runtime.test.mjs — finite checks, not theorem proving |
| 83 | 20 | AI-Powered SOAR | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 84 | 20 | Multi-Agent Security | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 85 | 20 | Human-in-the-Loop | source/partial | compliance/ADVANCED-CONTROLS.md — owner review |
| 86 | 21 | Confidential Computing | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 87 | 21 | Trusted Execution Environment (TEE) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 88 | 21 | Intel TDX | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 89 | 21 | AMD SEV-SNP | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 90 | 21 | Intel SGX | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 91 | 21 | ARM TrustZone | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 92 | 22 | Remote Attestation | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 93 | 22 | Hardware Root of Trust | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 94 | 22 | Hardware Security Module (HSM) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 95 | 22 | TPM | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 96 | 22 | Secure Boot | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 97 | 22 | Measured Boot | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 98 | 23 | Memory Tagging Extension (MTE) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 99 | 23 | Control-Flow Integrity (CFI) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 100 | 23 | CHERI | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 101 | 23 | Capability-Based Security | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 102 | 23 | MicroVM Isolation | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 103 | 23 | WebAssembly Sandboxing | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 104 | 24 | Anycast DDoS Mitigation | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 105 | 24 | ZTNA | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 106 | 24 | SASE | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 107 | 24 | SSE | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 108 | 24 | NDR | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 109 | 24 | DNSSEC | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 110 | 25 | DNS over HTTPS (DoH) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 111 | 25 | Encrypted Client Hello (ECH) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 112 | 25 | Oblivious HTTP (OHTTP) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 113 | 25 | API Gateway Security | source/partial | worker/guard.mjs — static edge only, Supabase API separately authorized |
| 114 | 25 | Network Microsegmentation | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 115 | 25 | Egress Filtering | source/partial | worker/security-telemetry.mjs — configured HTTPS collector, redirect disabled; no network-wide filter |
| 116 | 26 | Adaptive Rate Limiting | source/partial | worker/omega-signal.mjs; database/omega_vault.sql — fixed limits, no adaptive throttling claim |
| 117 | 26 | Bot Management | source/partial | captcha.js; database/family_identity_upgrade_v2_guard.sql — separate relief server CAPTCHA pending |
| 118 | 26 | Privacy Pass | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 119 | 26 | RPKI | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 120 | 26 | eBPF Security | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 121 | 27 | SLSA 1.2 | source/partial | .github/workflows/release-provenance.yml — no SLSA level claim |
| 122 | 27 | Sigstore | source/partial | .github/workflows/release-provenance.yml — attestation mechanism |
| 123 | 27 | Cosign | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 124 | 27 | in-toto | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 125 | 27 | SBOM | source/partial | scripts/release_inventory.py; .github/workflows/release-provenance.yml |
| 126 | 27 | VEX | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 127 | 28 | Reproducible Builds | source/partial | .github/workflows/release-provenance.yml |
| 128 | 28 | Build Provenance | source/partial | .github/workflows/release-provenance.yml |
| 129 | 28 | Artifact Attestation | source/partial | .github/workflows/release-provenance.yml |
| 130 | 28 | Cryptographic Transparency Logs | source/partial | scripts/release_transparency.py — independent anchoring not verified |
| 131 | 28 | The Update Framework (TUF) | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 132 | 28 | SAST | source/partial | .github/workflows/advanced-security.yml |
| 133 | 29 | DAST | source/partial | .github/workflows/advanced-security.yml — isolated test |
| 134 | 29 | IAST | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 135 | 29 | SCA | source/partial | .github/workflows/advanced-security.yml; .github/dependabot.yml |
| 136 | 29 | Secret Scanning | source/partial | .github/workflows/security.yml |
| 137 | 29 | Infrastructure-as-Code Scanning | source/partial | .github/workflows/advanced-security.yml — inspect scanner scope |
| 138 | 29 | Policy-as-Code | source/partial | scripts/validate_public_build.py; worker/pages-omega.mjs |
| 139 | 30 | Immutable Infrastructure | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 140 | 30 | Signed Commits | source/partial | repository ruleset/signers need owner verification |
| 141 | 31 | Formal Verification | source/partial | tests/aegis-runtime.test.mjs — finite exhaustive checks only |
| 142 | 31 | Model Checking | source/partial | tests/aegis-runtime.test.mjs — finite methods/path matrix |
| 143 | 31 | Symbolic Execution | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 144 | 31 | Concolic Testing | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 145 | 31 | Abstract Interpretation | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 146 | 31 | SMT Solvers | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 147 | 32 | Automated Theorem Proving | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 148 | 32 | Proof-Carrying Code | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 149 | 32 | Information Flow Control | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 150 | 32 | Noninterference Analysis | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 151 | 32 | Property-Based Testing | source/partial | tests/omega-pages.test.mjs — generated test cases |
| 152 | 32 | Memory-Safe Programming | source/partial | worker/*.mjs — managed JS runtime, not complete memory safety |
| 153 | 33 | Differential Testing | source/partial | tests/aegis-runtime.test.mjs; scripts/verify-pages-edge.py — compare expected response policy |
| 154 | 34 | Differential Privacy | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 155 | 34 | Private Information Retrieval | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 156 | 34 | Private Set Intersection | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 157 | 34 | Privacy-Preserving Analytics | source/partial | worker/omega-signal.mjs — aggregate privacy-safe metrics |
| 158 | 34 | Data Tokenization | source/partial | database/family_identity_registry.sql — keyed identity fingerprint, not full token vault |
| 159 | 34 | Dynamic Data Masking | source/partial | database/handbook_export_breaker.sql — legacy masked reports |
| 160 | 35 | Row-Level Security (RLS) | source/partial | database/aegis_policy_verify.sql — live check: 13 private tables, zero direct-grant/RLS violations |
| 161 | 35 | Column-Level Security | source/partial | database/launch_security_hardening.sql — grants; field-level test required |
| 162 | 35 | Field-Level Encryption | source/partial | database/family_identity_upgrade_v2.sql — pgp_sym_encrypt AES256 |
| 163 | 35 | Data Loss Prevention (DLP) | source/partial | scripts/validate_public_build.py; .github/workflows/security.yml — no full production DLP claim |
| 164 | 35 | Database Activity Monitoring | source/partial | database/security_observability.sql |
| 165 | 35 | Tamper-Evident Logging | source/partial | database/omega_vault.sql; database/omega_audit_verify.sql |
| 166 | 36 | Append-Only Logs | source/partial | database/aegis_transparency.sql — append trigger verified active |
| 167 | 36 | Cryptographic Erasure | source/partial | database/family_identity_upgrade_v2.sql — deletion not cryptographic erasure |
| 168 | 37 | Cyber Threat Intelligence (CTI) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 169 | 37 | OSINT | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 170 | 37 | STIX | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 171 | 37 | TAXII | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 172 | 37 | SIEM | source/partial | worker/security-telemetry.mjs — external collector configured only if bindings available |
| 173 | 37 | SOAR | source/partial | worker/siem-breaker.mjs — partial automation; no full SOAR claim |
| 174 | 38 | XDR | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 175 | 38 | EDR | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 176 | 38 | ITDR | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 177 | 38 | EASM | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 178 | 38 | CAASM | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 179 | 38 | CNAPP | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 180 | 39 | ASPM | provider/owner | Confirm support, configure provider/owner, test deny/allow and recovery. |
| 181 | 39 | Threat Hunting | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 182 | 39 | Security Knowledge Graphs | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 183 | 40 | Red Teaming | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 184 | 40 | Blue Teaming | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 185 | 40 | Purple Teaming | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 186 | 40 | Breach and Attack Simulation (BAS) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 187 | 40 | Continuous Security Validation | source/partial | .github/workflows/aegis-defense.yml; tests/aegis-runtime.test.mjs |
| 188 | 40 | Chaos Security Engineering | source/partial | tests/restore-drill.sh; tests/omega-signal.test.mjs |
| 189 | 41 | Fuzz Testing | source/partial | tests/omega-pages.test.mjs — bounded synthetic matrix |
| 190 | 41 | Threat Modeling | source/partial | compliance/RISK-REGISTER.md |
| 191 | 41 | Attack Surface Analysis | source/partial | scripts/validate_public_build.py; scripts/aegis_operational.py |
| 192 | 41 | Security Regression Testing | source/partial | tests/worker-guard.test.mjs; tests/omega-pages.test.mjs; database/omega_vault_regression.sql |
| 193 | 42 | Quantum Internet Security | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 194 | 42 | Artificial Immune Systems | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 195 | 42 | Neuromorphic Cybersecurity | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 196 | 42 | Swarm Intelligence Defense | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 197 | 42 | Game-Theoretic Cyber Defense | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 198 | 42 | Cognitive Cyber Defense | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 199 | 43 | Self-Adaptive Software Security | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 200 | 43 | Unikernel Security | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 201 | 43 | Physically Unclonable Functions (PUF) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 202 | 43 | Zero-Knowledge Machine Learning | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 203 | 43 | Obfuscated Computation | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 204 | 43 | Cryptographic Verifiable Computing | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 205 | 44 | Decentralized Identifiers (DID) | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |
| 206 | 44 | Verifiable Credentials | specialized/research | No production activation claimed; evaluate applicability and test in isolated synthetic environment. |

## 29 threat classes — defensive mapping only

| ID | Page | Threat | Defensive measure / gap |
|---:|---:|---|---|
| 1 | 45 | Zero-Day Attack | patch provider; isolate function |
| 2 | 45 | Advanced Persistent Threat (APT) | MFA, audit and least privilege |
| 3 | 45 | Supply Chain Attack | release provenance and pinned dependencies |
| 4 | 45 | Session Hijacking | session gates and MFA |
| 5 | 46 | Credential Stuffing | rate guard and CAPTCHA, relief CAPTCHA not verified |
| 6 | 46 | Cross-Site Scripting (XSS) | CSP, SRI, schema checks |
| 7 | 46 | SQL Injection | parameterized functions and RLS |
| 8 | 46 | Server-Side Request Forgery (SSRF) | fixed collector destinations, redirects denied |
| 9 | 47 | Remote Code Execution (RCE) | static edge and isolated tests |
| 10 | 47 | HTTP Request Smuggling | provider parser; no origin proxy under app control |
| 11 | 47 | Web Cache Poisoning | canonical path checks and no-store |
| 12 | 47 | Prototype Pollution | vendored dependency checks |
| 13 | 48 | Broken Object-Level Authorization (BOLA) | RLS and private API gates |
| 14 | 48 | Race Condition | transactional export quotas |
| 15 | 48 | Business Logic Attacks | server-side registration and export validation |
| 16 | 48 | OAuth Attacks | MFA and provider OAuth configuration review |
| 17 | 49 | Side-Channel Attacks | provider and library review; no measured side-channel claim |
| 18 | 49 | Watering Hole Attacks | CSP/SRI and dependency pinning |
| 19 | 49 | Data Poisoning | no ML ingestion pipeline in this site |
| 20 | 49 | Prompt Injection | no user-facing agent; no agent deployment claim |
| 21 | 50 | DDoS | provider mitigation plus bounded edge events |
| 22 | 50 | Insider Threats | MFA, audit log and operator review |
| 23 | 50 | Cross-Site Request Forgery (CSRF) | token-auth API + cross-site CSP report denial |
| 24 | 50 | Remote File Inclusion / Unsafe Uploads | private attachment quarantine; scanner deployment unverified |
| 25 | 51 | Clickjacking | frame-ancestors and X-Frame-Options |
| 26 | 51 | Dependency Confusion | pinned dependencies and SBOM |
| 27 | 51 | DNS Hijacking | provider DNS configuration and TLS verification |
| 28 | 51 | Broken Authentication | MFA, session gates and token lifetime |
| 29 | 52 | Sensitive Data Exposure | private schemas, masking, encryption, no-store and export breaker |

## Acceptance and operational responsibilities (pp. 53–58)

- Existing deployment baseline commit 51b218976b991468eef1a2f62d4f9847eb876fbd: GitHub Pages, Cloudflare deployment, portal security, independent security and signed release workflows reported success. This is baseline evidence, not post-change evidence.
- New edge tests cover canonical paths, denial of external redirects, privacy headers, cookie stripping, cross-site report rejection, release-only Pages paths and exclusions.
- Database: live metadata check returned 13 identity-private tables, zero violations for RLS and direct anon/authenticated grants, append-only trigger active. Supabase advisor informational no-policy findings are not automatically vulnerabilities; public SECURITY DEFINER endpoints need per-function review.
- Operator-only export circuit breaker: database/handbook_export_breaker.sql. Keep registration and information pages available; only authorized operator can toggle the private setting. Do not expose it via public RPC. Apply migration transactionally and preserve original setting on rollback; acceptance check denies a synthetic export before any beneficiary read.
- Owner/provider gates: account MFA/passkeys and recovery, rulesets/required checks, managed WAF/rate controls, direct relief CAPTCHA verification, real encrypted backup restore and retention, SIEM delivery, key rotation, temporary export approvals, and alert thresholds. These are not certified by this register.
- Incident actions: verify signal, assess impact, contain only affected owned function, preserve logs, remediate, restore verified version, notify/review. Never retaliate against external infrastructure.
- Metrics: document MTTD, MTTR, RTO/RPO, authentication coverage, authorization test coverage, release test outcomes and false positives. No invented security score.

## Follow-up production security rollout — 7 December 2026

- Session revocation, new-password minimum 15 Unicode characters (existing login compatibility retained), monotonic rate windows, and a staged Turnstile gateway: see [relief gate](HANDBOOK-RELIEF-GATE.md). CAPTCHA activation remains contingent on private provider-secret verification and staging acceptance; no automatic fallback when enabled.
- Statistical aggregate anomaly detection (robust bounded EWMA, no visitor tracking, no automatic denial) now has source implementation and tests. This is not full AI anomaly detection or autonomous cyber defense; techniques 58 and 75 remain partial. No training data or third-party AI processor receives beneficiary data.
- The remaining provider-specific/research technologies retain their prior acceptance gaps. No new security certification or global completion score is claimed.
