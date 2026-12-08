#!/usr/bin/env python3
"""Fail closed on actual service-role JWTs, Supabase secret keys or private PEM blocks.
Report only aggregate findings. Complements rather than replaces Gitleaks."""
import argparse, base64, json, re
from pathlib import Path
from validate_public_build import validate

JWT = re.compile(rb'(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{4,1000}\.([A-Za-z0-9_-]{4,4000})\.[A-Za-z0-9_-]{12,1000}(?![A-Za-z0-9_-])')
SECRET = re.compile(rb'sb_secret_[A-Za-z0-9_-]{12,}|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----')
# Provider credential signatures. Public API identifiers are deliberately not secrets.
PROVIDER_SECRET = re.compile(rb"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255}|xox[baprs]-[A-Za-z0-9-]{16,255}|sk_live_[A-Za-z0-9]{16,255}|rk_live_[A-Za-z0-9]{16,255}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16})(?![A-Za-z0-9_-])")
PRIVATE_ASSIGNMENT = re.compile(rb"(?i)(?:aws_secret_access_key|service_role_key|cloudflare_api_token|telegram_bot_token|database_password)\s*[:=]\s*['\"][A-Za-z0-9_:/+.-]{20,255}['\"]")
def findings(data):
    hits = len(SECRET.findall(data)) + len(PROVIDER_SECRET.findall(data)) + len(PRIVATE_ASSIGNMENT.findall(data))
    for token in JWT.finditer(data):
        try:
            payload = token.group(1)
            value = json.loads(base64.urlsafe_b64decode(payload + b'=' * (-len(payload) % 4)))
            hits += isinstance(value, dict) and value.get('role') == 'service_role'
        except (ValueError, UnicodeError):
            continue
    return hits

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', nargs='?')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        encode = lambda x: base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b'=')
        assert findings(encode({'alg':'HS256'})+b'.'+encode({'role':'service_role'})+b'.AAAAAAAAAAAAAAAA') == 1
        assert findings(encode({'alg':'HS256'})+b'.'+encode({'role':'anon'})+b'.AAAAAAAAAAAAAAAA') == 0
        for sample in [b'gh' + b'p_' + b'A'*36, b'AK' + b'IA' + b'B'*16, b'sk_' + b'live_' + b'C'*24, b'xox' + b'b-' + b'D'*20, b'cloudflare_api_token=' + b'"' + b'E'*32 + b'"']:
            assert findings(sample)>0
        print('Synthetic privileged JWT and provider credential rejection verified')
        return 0
    if not args.root: parser.error('release directory required')
    root = Path(args.root)
    validate(root)
    total = sum(findings(p.read_bytes()) for p in root.rglob('*') if p.is_file())
    print('Public release credential findings:', total)
    return int(total != 0)

if __name__ == '__main__': raise SystemExit(main())
