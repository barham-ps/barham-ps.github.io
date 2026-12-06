#!/usr/bin/env python3
"""Small read-only deployment check against the two owned Pages origins only."""
import argparse, http.client, ssl, time
from pathlib import Path
HOSTS=('omega-security-preview.barham-ps.pages.dev','barham-ps.pages.dev')

def check(host):
    ctx=ssl.create_default_context()
    def request(method,path):
        c=http.client.HTTPSConnection(host,timeout=15,context=ctx)
        try:
            c.request(method,path,headers={'User-Agent':'PortalReleaseMonitor/1.0','Cache-Control':'no-cache','Accept-Encoding':'identity'})
            r=c.getresponse(); body=r.read(1024*1024+1); return r.status,r.headers,body
        finally:c.close()
    s,h,body=request('GET','/')
    assert s==200 and h.get('X-Family-Guard')=='omega-pages' and body==Path('index.html').read_bytes(), 'home or guard mismatch'
    assert "frame-ancestors 'none'" in h.get('Content-Security-Policy','') and h.get('X-Frame-Options')=='DENY', 'headers missing'
    s,h,_=request('HEAD','/families/'); assert s==200 and h.get('Cache-Control')=='no-store' and 'noindex' in h.get('X-Robots-Tag',''), 'private route protection missing'
    for method,path,status in [('GET','/security-firewall-check',204),('GET','/_worker.js',404),('GET','/database/omega-test.sql',404),('POST','/',405)]:
        actual,h,body=request(method,path)
        if path=='/_worker.js':
            assert actual==404 and b'inspectOmegaRequest' not in body and b'OMEGA_CONFIG' not in body, 'worker source exposed'
            continue
        assert actual==status and h.get('X-Family-Guard')==('active' if status==204 else 'omega-denied') and body==b'', 'guard mismatch'
    print('Verified Pages edge and public release:',host)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('host',choices=HOSTS);args=p.parse_args()
    for attempt in range(6):
        try:check(args.host);break
        except (AssertionError,OSError,http.client.HTTPException) as exc:
            print('Not yet verified:',type(exc).__name__,str(exc)[:120]);
            if attempt==5:raise SystemExit(1)
            time.sleep(10)
