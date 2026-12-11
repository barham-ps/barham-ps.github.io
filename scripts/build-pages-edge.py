#!/usr/bin/env python3
"""Generate a Pages-only _worker.js after verifying the exact public release.
The generated module is reserved by Pages; never add it to dist or GitHub Pages.
"""
import json, sys
from pathlib import Path
from validate_public_build import public_paths, validate
ROOT=Path(__file__).resolve().parent.parent

def config():
    rules=[]
    for raw in (ROOT/'_headers').read_text().splitlines():
        if not raw.strip() or raw.lstrip().startswith('#'): continue
        if raw.startswith('/'):
            rules.append([raw,{}]);continue
        if not rules or not raw.startswith('  '): raise ValueError('unexpected headers syntax')
        if raw.strip().startswith('! '):
            key=raw.strip()[2:].strip()
            if not key or ':' in key or any(c.isspace() for c in key): raise ValueError('invalid header removal')
            rules[-1][1][key]=None
            continue
        key,sep,value=raw.strip().partition(':')
        if not sep or not value.strip(): raise ValueError('invalid header')
        rules[-1][1][key]=value.strip()
    if rules[0][0]!='/*' or 'Content-Security-Policy' not in rules[0][1]: raise ValueError('missing global policy')
    return {'paths':public_paths(),'headers':rules}

if __name__=='__main__':
    if len(sys.argv)!=2: raise SystemExit('usage: build-pages-edge.py PAGES_DEPLOY_DIRECTORY')
    target=Path(sys.argv[1]).resolve()
    if target==ROOT/'dist' or target==ROOT: raise SystemExit('use separate Pages deployment directory')
    validate(target)
    if (target/'_worker.js').exists(): raise SystemExit('unexpected existing worker')
    source=(ROOT/'worker/pages-omega.mjs').read_text()
    shared='import {readCspBody} from "./csp-body.mjs";\nimport {staticAssetRequest,staticRedirect,cleanStaticResponse,applyPublicFontCache,applyDocumentPolicy} from "./static-boundary.mjs";\nimport {validReadEnvelope,authorizeStatic,looksLikeScanner} from "./waf-policy.mjs";\n'
    if not source.startswith(shared): raise ValueError('Pages collector module no longer imports shared reader')
    source='\n'.join((ROOT/'worker'/name).read_text() for name in ('csp-body.mjs','static-boundary.mjs','waf-policy.mjs'))+'\n'+source[len(shared):]
    (target/'_worker.js').write_text(source+'\nexport default createPagesGuard('+json.dumps(config(),separators=(',',':'))+');\n')
    print('Pages-only edge module generated; static allowlist unchanged')
