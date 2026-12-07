import unittest, json
from pathlib import Path
import re
class ContentPolicyTest(unittest.TestCase):
    def test_default_deny_and_host_consistency(self):
        root=Path('index.html').read_text()
        meta=re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"',root).group(1)
        headers=Path('_headers').read_text()
        edge=re.search(r'^  Content-Security-Policy: (.+)$',headers,re.M).group(1)
        vercel=json.loads(Path('vercel.json').read_text())['headers'][0]['headers']
        policy=next(h['value'] for h in vercel if h['key']=='Content-Security-Policy')
        self.assertTrue(meta.startswith("default-src 'none';"))
        self.assertEqual(policy,meta+"; frame-ancestors 'none'")
        self.assertEqual(edge,policy+"; report-uri /__security/csp")
        self.assertIn("style-src 'self' https://hcaptcha.com",headers.split('Content-Security-Policy-Report-Only: ',1)[1].splitlines()[0])
        self.assertIn('Cross-Origin-Embedder-Policy-Report-Only: credentialless',headers)
        self.assertNotIn('Cross-Origin-Embedder-Policy: credentialless',headers.split('\n/genealogy',1)[0])
        blocks=re.split(r'(?m)^(/[^\n]*)\n',headers)
        enforced={blocks[i] for i in range(1,len(blocks),2) if 'Cross-Origin-Embedder-Policy: credentialless' in blocks[i+1]}
        expected={'/'+a for route in ('about','history','membership','en','en/history','en/membership','trust') for a in (route,route+'/',route+'/index.html')}
        self.assertEqual(enforced,expected)
        self.assertIn('  Cache-Control: no-store',headers.split('/families',1)[0])
        self.assertNotIn("'unsafe-inline'",next(d for d in meta.split(';') if d.strip().startswith('script-src ')))
if __name__=='__main__': unittest.main()
