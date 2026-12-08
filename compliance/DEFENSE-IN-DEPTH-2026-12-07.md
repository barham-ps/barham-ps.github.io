# Public portal defense-in-depth boundary

## Implemented in this change
- Preserve the newly deployed source default-deny CSP on the Cloudflare response policy, Vercel configuration and both HTML meta policies. Explicit script attribute prohibition and no base URL override. Existing explicit resource sources remain to preserve login, CAPTCHA, public content and API compatibility. Inline CSS is deliberately retained on the main application; removing it requires separate browser and CAPTCHA testing.
- Both edge handlers strip Cookie, Authorization and Proxy-Authorization before calling the static asset binding, preserve HEAD and conditional headers, and request manual redirect handling. This is defense in depth, not physical isolation.
- Live header checks reject a weaker default/base policy, duplicate directives and permissive script sources/attributes on Cloudflare. GitHub Pages limitations remain reported separately.

## Deployment and capability boundary
The checked-in database migrations, MFA, RLS, append-only audit controls, honeypot signals, release scanners, monitored PQC probes and recovery procedures are separate controls. Source presence alone is not evidence that a production control is enabled. Validate each with the existing operational workflows and private provider console. Do not place private data or credentials in this public repository or its GitHub Pages build.

The *.pages.dev and *.github.io parent DNS zones and edge infrastructure are provider-controlled. Registry lock, DNSSEC on an independently owned zone, configurable WAF policies, HSM-backed keys, provider security settings and TLS policy require separate provider-side verification. GitHub Pages cannot execute this Cloudflare guard or emit arbitrary custom HTTP response headers. Meta CSP cannot enforce frame-ancestors or HSTS.

Physical air gaps, one-way hardware diodes, TEMPEST/SCIF, biometric building access and RF shielding are facility/hardware controls, not frontend features. No physical security, anonymous intelligence submission infrastructure, electronic jamming, or full quantum-resistance is claimed. The portal must remain reachable for authorized family members. Treat private submissions as sensitive; do not publish records or route them through public decoys.

References: NIST SP 800-207; Cloudflare Pages Headers documentation; GitHub Pages custom workflow documentation.
