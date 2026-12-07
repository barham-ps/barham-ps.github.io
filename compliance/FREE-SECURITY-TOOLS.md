# Free security tool coverage (no custom domain or paid service)

This workflow intentionally separates execution, advisory findings, and production enforcement.
No real credentials, database dumps, family records, or unredacted reports are uploaded.
Public artifacts contain only the pinned browser package inventory and release digest/signature.
The scanner exit-state and sanitized summary must be inspected before claiming success.

| Technology | Scope |
|---|---|
| Zizmor | Offline GitHub workflow security audit, advisory counts |
| Actionlint | Workflow validation, advisory counts |
| OSV-Scanner | Fresh lockfile for the two deployed browser package versions, independent vulnerability query |
| Semgrep CE | Two local targeted rules, synthetic positive test and repository scan (not comprehensive) |
| Syft | Independent CycloneDX inventory for the deployed browser packages |
| Grype | Vulnerability matches against Syft inventory |
| Cosign | Keyless signed public release digest on main only, explicit OIDC identity verification |
| SLSA | Existing release-provenance.yml attestation verification using SLSA v1 predicate; no claim of certification or specific SLSA level |
| Restic | Synthetic encrypted repository, integrity check, byte-identical restore, ephemeral only |
| YARA | Synthetic positive/negative rule controls and public-build scan for that signature, not full malware coverage |
| Nikto | Time-bounded loopback static build scan, not live-site exploitation |
| ModSecurity + OWASP CRS | Isolated Apache lab, benign versus blocked synthetic XSS; no claim of production proxy |
| Suricata | Offline synthetic packet replay, not production network monitoring |
| OpenBao | Loopback dev-mode synthetic read-only token policy exercise, never real secrets |
| Falco | Not deployed: persistent controlled Linux runtime and suitable kernel visibility required |
| Wazuh | Not deployed: persistent manager and agents required |
| CrowdSec | Not deployed: trusted access to actual logs and enforcement integration required |
| BunkerWeb | Not deployed: production proxy under owner's control required |

Ubuntu packages are installed from signed OS repositories; downloaded release binaries are SHA-256 pinned.
Semgrep CE is version-pinned from PyPI in an isolated environment (its transitive wheels are not hash-locked).
Nikto is pinned to an upstream Git commit. Advisory findings do not imply a clean scan.
The runner has no production privileges and all lab inputs are synthetic. A hosted runner is not
a continuous production security appliance. Restic tests are not external immutable backups.
Public GitHub-hosted standard runners are used; do not switch to paid runners or storage.
Never use these lab configurations as production configurations.
