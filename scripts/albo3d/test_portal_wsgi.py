import os
import tempfile
import unittest
from pathlib import Path
from albo3d import call_wsgi
from portal_wsgi import make_portal, ALLOWED, routes, header_rules

HEADERS = Path(__file__).resolve().parents[2] / "_headers"

class TestPortal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "public"
        self.root.mkdir()
        for name in ALLOWED:
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(HEADERS.read_bytes() if name == "_headers" else b"public fixture")
        root = self.root
        (root/"genealogy/gaza.json").write_text('{"publicationStatus":"privacy-review","personCount":0,"nodes":[{"id":0,"name":"عائلة برهم","generation":0,"parent":null}]}',encoding="utf-8")
        (root/"genealogy/index.html").write_text('<li data-node="0" data-name="عائلة برهم" data-generation="0" data-search=""></li>',encoding="utf-8")
        self.state = self.base / "private"
        self.app = make_portal(self.root, self.state, ("site.test",), b"x"*32, enforce=True)

    def test_exact_routes_and_policy(self):
        for path in ("/", "/families", "/families/", "/families/index.html", "/.well-known/security.txt"):
            status, headers, data = call_wsgi(self.app, path=path)
            self.assertEqual((status, data), (200, b"public fixture"))
            self.assertIn("content-security-policy", headers)
        self.assertEqual(call_wsgi(self.app, path="/families/")[1]["cache-control"], "no-store")

    def test_cloudflare_header_removal(self):
        policy = self.root / "_headers"
        policy.write_text("/*\n  Content-Security-Policy: default-src 'self'\n  Access-Control-Allow-Origin: *\n/families/*\n  ! Access-Control-Allow-Origin\n")
        rules = header_rules(policy)
        self.assertIsNone(rules[-1][1]["access-control-allow-origin"])
        app = make_portal(self.root, self.state, ("site.test",), b"x"*32)
        self.assertEqual(call_wsgi(app, path="/")[1]["access-control-allow-origin"], "*")
        self.assertNotIn("access-control-allow-origin", call_wsgi(app, path="/families/")[1])

    def test_private_files_and_unknown_routes_denied(self):
        for i, path in enumerate(("/_headers", "/scripts/albo3d.py", "/database/example.sql", "/unknown")):
            status, _, _ = call_wsgi(self.app, path=path, ip=f"192.0.2.{i+1}")
            self.assertEqual(status, 404)

    def test_full_guard_blocks_honeypot(self):
        self.assertEqual(call_wsgi(self.app, path="/.env")[0], 403)

    def test_head_and_post(self):
        status, headers, body = call_wsgi(self.app, path="/", method="HEAD")
        self.assertEqual((status, headers["content-length"], body), (200, "14", b""))
        self.assertEqual(call_wsgi(self.app, path="/", method="POST")[0], 405)

    def test_rejects_unexpected_asset_and_state_in_public(self):
        (self.root / "not-published.txt").write_text("unexpected")
        with self.assertRaises(ValueError):
            make_portal(self.root, self.state, ("site.test",), b"x"*32)
        (self.root / "not-published.txt").unlink()
        with self.assertRaises(ValueError):
            make_portal(self.root, self.root / "state", ("site.test",), b"x"*32)

    def test_monitor_serves_every_allowed_fixture(self):
        app = make_portal(self.root, self.state, ("site.test",), b"x"*32)
        for i, path in enumerate(routes()):
            self.assertEqual(call_wsgi(app, path=path, ip=f"198.51.100.{i+1}")[0], 200, path)

    def test_monitor_still_rejects_unknown_host(self):
        app = make_portal(self.root, self.state, ("site.test",), b"x"*32)
        self.assertEqual(call_wsgi(app, host="other.test")[0], 400)

    def test_shared_state_and_dlp(self):
        self.assertEqual(call_wsgi(self.app, path="/.env")[0], 403)
        other = make_portal(self.root, self.state, ("site.test",), b"x"*32, enforce=True)
        self.assertEqual(call_wsgi(other)[0], 403)
        self.assertTrue((self.state / "state.db").exists())

if __name__ == "__main__":
    unittest.main()
