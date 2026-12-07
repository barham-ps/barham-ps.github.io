#!/usr/bin/env python3
"""Fail closed on actual service-role JWTs, Supabase secret keys or private PEM blocks.
Report only aggregate findings. Complements rather than replaces Gitleaks."""
import argparse, base64, json, re
from pathlib import Path
from validate_public_build import validate

JWT = re.compile(rb'(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{4,1000}\.([A-Za-z0-9_-]{4,4000})\.[A-Za-z0-9_-]{12,1000}(?![A-Za-z0-9_-])')
SECRET = re.compile(rb'sb_secret_[A-Za-z0-9_-]{12,}|-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----')
def findings(data):
    hits = len(SECRET.findall(data))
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
        print('Synthetic privileged JWT rejection verified')
        return 0
    if not args.root: parser.error('release directory required')
    root = Path(args.root)
    validate(root)
    total = sum(findings(p.read_bytes()) for p in root.rglob('*') if p.is_file())
    print('Public release credential findings:', total)
    return int(total != 0)

if __name__ == '__main__': raise SystemExit(main())
