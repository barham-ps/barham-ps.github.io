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
        self.assertIn("style-src 'self';",headers.split('Content-Security-Policy-Report-Only: ',1)[1].splitlines()[0])
        self.assertNotIn('hcaptcha.com',headers)
        self.assertNotIn('*',edge)
        self.assertIn("script-src 'self' https://challenges.cloudflare.com;",edge)
        self.assertIn("frame-src https://challenges.cloudflare.com;",edge)
        self.assertIn('Cross-Origin-Embedder-Policy-Report-Only: credentialless',headers)
        self.assertNotIn('Cross-Origin-Embedder-Policy: credentialless',headers.split('\n/genealogy',1)[0])
        blocks=re.split(r'(?m)^(/[^\n]*)\n',headers)
        enforced={blocks[i] for i in range(1,len(blocks),2) if 'Cross-Origin-Embedder-Policy: credentialless' in blocks[i+1]}
        expected={'/'+a for route in ('about','history','membership','en','en/history','en/membership','trust') for a in (route,route+'/',route+'/index.html')}
        self.assertEqual(enforced,expected)
        self.assertIn('  Cache-Control: no-store',headers.split('/families',1)[0])
        self.assertNotIn("'unsafe-inline'",next(d for d in meta.split(';') if d.strip().startswith('script-src ')))
    def test_main_does_not_allow_inline_styles(self):
        import hashlib, base64
        root=Path('index.html').read_text()
        meta=re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"',root).group(1)
        directives={part.strip().split()[0]:part.strip().split()[1:] for part in meta.split(';') if part.strip()}
        self.assertTrue(set(directives['style-src']).isdisjoint({"'unsafe-inline'", 'data:', 'https:', 'http:', '*'}))
        self.assertNotRegex(root,re.compile(r'<style\b|\sstyle\s*=',re.I))
        self.assertNotRegex(Path('portal.js').read_text(),r"\.style\.cssText|setAttribute\(['\"]style")
        for filename in ('portal.css','portal-csp.css','portal.js'):
            integrity='sha384-'+base64.b64encode(hashlib.sha384(Path(filename).read_bytes()).digest()).decode()
            self.assertRegex(root,rf'\./{re.escape(filename)}\?v=\d+" integrity="{re.escape(integrity)}"')
        self.assertIn('publickey-credentials-create=(self)',Path('_headers').read_text())
    def test_script_free_routes_have_enforced_strict_policy(self):
        headers=Path('_headers').read_text()
        blocks=re.split(r'(?m)^(/[^\n]*)\n',headers)
        rules={blocks[i]:blocks[i+1] for i in range(1,len(blocks),2)}
        for route in ('about','history','membership','en','en/history','en/membership','trust'):
            html=Path(route+'/index.html').read_text()
            self.assertNotRegex(html,re.compile(r'<script\b|<style\b|\sstyle\s*=',re.I))
            meta=re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"',html).group(1)
            self.assertIn("trusted-types 'none'; require-trusted-types-for 'script'",meta)
            self.assertIn("script-src 'none'",meta)
            self.assertNotIn('unsafe-inline',meta)
            for alias in ('/'+route,'/'+route+'/','/'+route+'/index.html'):
                self.assertIn('Content-Security-Policy: '+meta+"; frame-ancestors 'none'; upgrade-insecure-requests; report-uri /__security/csp", rules[alias])
if __name__=='__main__': unittest.main()
