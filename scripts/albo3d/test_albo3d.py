# -*- coding: utf-8 -*-
import json
import io
from unittest.mock import patch
import os
import tempfile
import unittest
from pathlib import Path

from albo3d import (Albo3d, AuditLog, Config, IntegrityGuard, ProofOfWork, RedTeam,
                    call_wsgi, demo_app, normalize, scan_text)
from albo3d import ManifestTampered


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def boom_app(environ, start_response):
    raise RuntimeError("secret db password in traceback")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = Clock()

    def guard(self, app=demo_app, **over):
        cfg = Config(clock=self.clock, secret=b"k" * 32,
                     log_path=os.path.join(self.tmp.name, "audit.jsonl"), **over)
        return Albo3d(app, cfg)


class TestNormalize(unittest.TestCase):
    def test_deep_decode_and_comments(self):
        self.assertIn("union select", normalize("UNION/**/SELECT"))
        self.assertIn("../", normalize("..%252f"))
        self.assertIn("<script>", normalize("＜script＞"))
        self.assertIn("union select", normalize("/*!50000UNION*/ SELECT"))

    def test_scan_text_weights(self):
        self.assertGreaterEqual(max(scan_text("1 UNION SELECT 1").values()), 50)
        self.assertEqual(scan_text("مرحبا بالعالم"), {})


class TestLayers(Base):
    def test_clean_request_passes_and_headers_added(self):
        g = self.guard()
        status, h, body = call_wsgi(g)
        self.assertEqual(status, 200)
        self.assertIn("content-security-policy", h)
        self.assertIn("strict-transport-security", h)
        self.assertNotIn("server", h)  # بصمة الخادم محجوبة

    def test_sqli_blocked_but_not_banned_first_time(self):
        g = self.guard()
        self.assertEqual(call_wsgi(g, query="q=1+UNION+SELECT+1,2--")[0], 403)
        # الاعتدال: أول مخالفة ترفض الطلب فقط، والطلب النظيف التالي يمر بتحدٍّ أو مباشرة
        self.assertNotEqual(call_wsgi(g, path="/ok")[0], 500)

    def test_second_strong_hit_bans(self):
        g = self.guard()
        call_wsgi(g, query="q=<script>x</script>")
        r = call_wsgi(g, query="q=<script>y</script>")
        self.assertEqual(r[0], 403)
        self.assertEqual(json.loads(r[2])["error"], "banned")
        self.assertEqual(call_wsgi(g)[0], 403)

    def test_honeypot_bans_immediately(self):
        g = self.guard()
        self.assertEqual(call_wsgi(g, path="/.env")[0], 403)
        self.assertEqual(call_wsgi(g, path="/")[0], 403)
        self.assertEqual(call_wsgi(g, path="/wp-login.php", ip="198.51.100.9")[0], 403)

    def test_honeypot_not_overbroad(self):
        g = self.guard()
        self.assertEqual(call_wsgi(g, path="/.well-known/security.txt")[0], 200)
        self.assertEqual(call_wsgi(g, path="/.github-pages", ip="198.51.100.10")[0], 200)

    def test_rate_limit_then_ban(self):
        g = self.guard()
        codes = [call_wsgi(g)[0] for _ in range(100)]
        self.assertIn(429, codes)
        self.assertEqual(codes[-1], 403)

    def test_sanity_checks(self):
        g = self.guard(allowed_hosts=("site.test",))
        self.assertEqual(call_wsgi(g, method="TRACE")[0], 405)
        self.assertEqual(call_wsgi(g, host="evil.example", ip="198.51.100.20")[0], 400)
        self.assertEqual(call_wsgi(g, method="POST", body=b"x" * (g.cfg.max_body + 1),
                                   ip="198.51.100.21")[0], 413)
        self.assertEqual(call_wsgi(g, method="POST", body=b"abc", ip="198.51.100.22",
                                   extra={"HTTP_TRANSFER_ENCODING": "chunked"})[0], 403)
        self.assertEqual(call_wsgi(g, path="/a%00b", ip="198.51.100.23")[0], 400)

    def test_csrf_origin(self):
        g = self.guard()
        r = call_wsgi(g, method="POST", body=b"a=1", content_type="application/x-www-form-urlencoded",
                      headers={"Origin": "https://evil.example"})
        self.assertEqual(r[0], 403)
        ok = call_wsgi(g, method="POST", body=b"a=1", ip="198.51.100.30",
                       content_type="application/x-www-form-urlencoded",
                       headers={"Origin": "http://site.test"})
        self.assertEqual(ok[0], 200)

    def test_csrf_token_roundtrip(self):
        g = self.guard()
        t = g.csrf_token("sess1")
        self.assertTrue(g.check_csrf("sess1", t))
        self.assertFalse(g.check_csrf("sess2", t))
        self.clock.advance(4000)
        self.assertFalse(g.check_csrf("sess1", t))

    def test_error_containment(self):
        g = self.guard(app=boom_app)
        status, _, body = call_wsgi(g)
        self.assertEqual(status, 500)
        self.assertNotIn(b"password", body)
        self.assertNotIn(b"Traceback", body)

    def test_allowlist_bypasses_waf(self):
        g = self.guard(allowlist=("10.1.0.0/16",))
        self.assertEqual(call_wsgi(g, query="q=<script>", ip="10.1.2.3")[0], 200)

    def test_xff_only_from_trusted_proxy(self):
        g = self.guard(trusted_proxies=("192.0.2.1",))
        # عميل عادي يحاول انتحال XFF: يُتجاهل
        call_wsgi(g, path="/.env", ip="198.51.100.40", headers={"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(call_wsgi(g, ip="198.51.100.40")[0], 403)
        # عبر وكيل موثوق: المحظور هو IP الحقيقي
        call_wsgi(g, path="/.env", ip="192.0.2.1", headers={"X-Forwarded-For": "7.7.7.7"})
        self.assertEqual(call_wsgi(g, ip="192.0.2.1", headers={"X-Forwarded-For": "7.7.7.7"})[0], 403)
        self.assertEqual(call_wsgi(g, ip="192.0.2.1", headers={"X-Forwarded-For": "8.8.8.8"})[0], 200)

    def test_monitor_mode_never_blocks(self):
        g = self.guard(enforce=False)
        self.assertEqual(call_wsgi(g, query="q=<script>x</script>")[0], 200)
        self.assertEqual(call_wsgi(g, path="/.env")[0], 200)

    def test_json_body_and_body_passthrough(self):
        seen = {}

        def echo(environ, sr):
            seen["body"] = environ["wsgi.input"].read()
            sr("200 OK", [("Content-Type", "text/plain")])
            return [b"ok"]
        g = self.guard(app=echo)
        payload = json.dumps({"name": "سارة", "bio": "hello"}).encode()
        self.assertEqual(call_wsgi(g, method="POST", body=payload,
                                   content_type="application/json")[0], 200)
        self.assertEqual(seen["body"], payload)  # التطبيق ما زال يستلم الجسم كاملًا


class TestModeration(Base):
    def test_decay_forgives(self):
        g = self.guard()
        for _ in range(3):
            self.assertEqual(call_wsgi(g, query="q=select+name+from+list")[0] in (200, 429), True)
        self.assertEqual(call_wsgi(g)[0], 429)       # وصل مستوى التحدي
        self.clock.advance(600)                       # 10 دقائق
        self.assertEqual(call_wsgi(g)[0], 200)        # سُمح له بلا تحدٍّ

    def test_pow_challenge_flow(self):
        g = self.guard()
        for _ in range(2):
            self.assertEqual(call_wsgi(g, query="q=select+name+from+list")[0], 200)
        r = call_wsgi(g, query="q=select+name+from+list")
        self.assertEqual(r[0], 429)
        info = json.loads(r[2])
        self.assertEqual(info["error"], "challenge")
        sol = ProofOfWork.solve(info["challenge"], info["difficulty"])
        hdr = {"X-Albo3d-Challenge": info["challenge"], "X-Albo3d-Solution": str(sol)}
        self.assertEqual(call_wsgi(g, headers=hdr)[0], 200)
        # إعادة استخدام نفس الحل مرفوضة
        self.assertFalse(g.pow.verify("198.51.100.7", info["challenge"], str(sol), info["difficulty"]))
        # حل مزيّف لا يرفع التحدي
        ip2 = "198.51.100.77"
        for _ in range(2):
            call_wsgi(g, query="q=select+name+from+list", ip=ip2)
        r2 = call_wsgi(g, query="q=select+name+from+list", ip=ip2)
        bad = {"X-Albo3d-Challenge": json.loads(r2[2])["challenge"], "X-Albo3d-Solution": "abc"}
        self.assertEqual(call_wsgi(g, headers=bad, ip=ip2)[0], 429)

    def test_pow_bound_to_ip(self):
        g = self.guard()
        ch = g.pow.issue("198.51.100.1")
        sol = ProofOfWork.solve(ch, 4)
        self.assertFalse(g.pow.verify("198.51.100.2", ch, str(sol), 4))
        self.assertTrue(g.pow.verify("198.51.100.1", ch, str(sol), 4))

    def test_ban_escalation_and_expiry(self):
        g = self.guard()
        call_wsgi(g, path="/.env")
        self.assertEqual(call_wsgi(g)[0], 403)
        self.clock.advance(301)                       # انتهى الحظر الأول (5د)
        self.assertEqual(call_wsgi(g)[0], 429)        # لكنه تحت المراقبة: تحدٍّ
        call_wsgi(g, path="/.env")                    # مخالفة ثانية
        self.clock.advance(301)
        self.assertEqual(call_wsgi(g)[0], 403)        # الحظر الثاني أطول (30د)
        self.clock.advance(1600)
        self.assertNotEqual(call_wsgi(g)[0], 403)

    def test_under_attack_tightens(self):
        g = self.guard()
        for i in range(25):
            call_wsgi(g, path="/.env", ip=f"203.0.113.{i + 1}")
        self.assertTrue(g.rep.under_attack())
        # ضعيفة (30) لا تُرفض عادة، لكنها تُرفض تحت الهجوم (العتبة 25)
        self.assertEqual(call_wsgi(g, query="q=%27best%27+--+by", ip="198.51.100.99")[0], 403)
        g2 = self.guard()
        self.assertEqual(call_wsgi(g2, query="q=%27best%27+--+by")[0], 200)


class TestAudit(Base):
    def test_chain_and_tamper_detection(self):
        g = self.guard()
        call_wsgi(g, query="q=<script>x</script>")
        call_wsgi(g, path="/.env", ip="198.51.100.5")
        ok, line = AuditLog.verify(g.cfg.log_path)
        self.assertTrue(ok)
        text = Path(g.cfg.log_path).read_text(encoding="utf-8")
        self.assertIn('"event":"deny"', text)
        Path(g.cfg.log_path).write_text(text.replace('"event":"deny"', '"event":"flag"', 1),
                                        encoding="utf-8")
        ok, line = AuditLog.verify(g.cfg.log_path)
        self.assertFalse(ok)
        self.assertEqual(line, 1)

    def test_log_resumes_chain_after_restart(self):
        g = self.guard()
        call_wsgi(g, path="/.env")
        g2 = self.guard()
        call_wsgi(g2, path="/.env", ip="198.51.100.6")
        self.assertTrue(AuditLog.verify(g.cfg.log_path)[0])


class TestIntegrity(Base):
    def make(self):
        root = Path(self.tmp.name) / "site"
        (root / "static").mkdir(parents=True)
        (root / "index.py").write_text("print('hello')\n", encoding="utf-8")
        (root / "static" / "a.css").write_text("body{color:#000}\n", encoding="utf-8")
        vault = Path(self.tmp.name) / "vault"
        audit = AuditLog(os.path.join(self.tmp.name, "int.jsonl"))
        ig = IntegrityGuard([root], vault, audit, secret=b"s" * 32)
        ig.snapshot()
        return root, vault, ig

    def test_modified_deleted_new(self):
        root, vault, ig = self.make()
        self.assertEqual(ig.check(), [])
        (root / "index.py").write_text("import os; os.system('evil')\n", encoding="utf-8")
        (root / "static" / "a.css").unlink()
        (root / "static" / "shell.php").write_text("<?php evil(); ?>", encoding="utf-8")
        kinds = sorted(f.kind for f in ig.scan_and_heal())
        self.assertEqual(kinds, ["deleted", "modified", "new"])
        self.assertEqual((root / "index.py").read_text(encoding="utf-8"), "print('hello')\n")
        self.assertTrue((root / "static" / "a.css").exists())
        self.assertFalse((root / "static" / "shell.php").exists())
        self.assertEqual(len(list((vault / "quarantine").iterdir())), 1)
        self.assertEqual(ig.check(), [])
        self.assertTrue(AuditLog.verify(os.path.join(self.tmp.name, "int.jsonl"))[0])

    def test_manifest_tamper_detected(self):
        root, vault, ig = self.make()
        mf = vault / "manifest.json"
        doc = json.loads(mf.read_text(encoding="utf-8"))
        k = next(iter(doc["files"]))
        doc["files"][k] = "0" * 64
        mf.write_text(json.dumps(doc), encoding="utf-8")
        ig2 = IntegrityGuard([root], vault, secret=b"s" * 32)
        with self.assertRaises(ManifestTampered):
            ig2.load()

    def test_corrupt_vault_blob_not_restored(self):
        root, vault, ig = self.make()
        sha = ig.files[str(root / "index.py")]
        (vault / "blobs" / sha).write_bytes(b"poisoned")
        (root / "index.py").write_text("x", encoding="utf-8")
        ig.scan_and_heal()
        self.assertEqual((root / "index.py").read_text(encoding="utf-8"), "x")

    def test_vault_must_be_outside_roots(self):
        root = Path(self.tmp.name) / "r"
        root.mkdir()
        with self.assertRaises(ValueError):
            IntegrityGuard([root], root / "vault")


class TestRedTeam(Base):
    def test_full_redteam_run(self):
        def factory():
            return Albo3d(demo_app, Config(log_path=os.devnull, secret=b"k" * 32))
        rep = RedTeam(factory).run()
        report = RedTeam.format(rep)
        self.assertTrue(RedTeam.passed(rep), "\n" + report)
        self.assertEqual(rep["false_positives"], [])


class TestHardening(Base):
    def test_monitor_malformed_length_passes_without_read(self):
        g = self.guard(enforce=False)
        self.assertEqual(call_wsgi(g, method="POST", extra={"CONTENT_LENGTH": "invalid"})[0], 200)

    def test_content_length_syntax_and_truncated_body(self):
        for value in ("+2", " 2", "2,2", "9" * 5000, "3"):
            g = self.guard()
            self.assertEqual(call_wsgi(g, method="POST", body=b"ab", extra={"CONTENT_LENGTH": value})[0], 400)

    def test_untrusted_te_and_bounded_terminated_input(self):
        g = self.guard()
        self.assertEqual(call_wsgi(g, extra={"HTTP_TRANSFER_ENCODING": "chunked"})[0], 403)
        g = self.guard(max_body=8)
        self.assertEqual(call_wsgi(g, extra={"wsgi.input_terminated": True, "wsgi.input": io.BytesIO(b"x"*9)})[0], 413)

    def test_terminated_input_replayed(self):
        def echo(env, sr):
            sr("200 OK", [])
            return [env["wsgi.input"].read()]
        g = self.guard(app=echo)
        self.assertEqual(call_wsgi(g, extra={"wsgi.input_terminated": True, "wsgi.input": io.BytesIO(b"hello")})[2], b"hello")

    def test_exact_origin_and_malformed_origin(self):
        for origin in ("http://site.test:8080", "https://site.test", "http://other.test", "http://[", "null"):
            g = self.guard(allowed_hosts=("site.test", "other.test"))
            self.assertEqual(call_wsgi(g, method="POST", headers={"Origin": origin})[0], 403)

    def test_pow_and_csrf_reject_malformed_unicode(self):
        g = self.guard()
        self.assertFalse(g.pow.verify("198.51.100.7", "1000000.abcdefabcdef.é", "0", 4))
        self.assertFalse(g.check_csrf("s", "1000000.é"))
        self.assertFalse(g.pow.verify("198.51.100.7", g.pow.issue("198.51.100.7"), "9"*6000, 4))

    def test_nested_json_returns_controlled_rejection(self):
        g = self.guard()
        self.assertEqual(call_wsgi(g, method="POST", body=b"["*1500+b"]"*1500, content_type="application/json")[0], 403)

    def test_multipart_boundary_case_preserved(self):
        g = self.guard()
        body = b'--AbC\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello\r\n--AbC--\r\n'
        self.assertEqual(call_wsgi(g, method="POST", body=body, content_type="multipart/form-data; boundary=AbC")[0], 200)

    def test_lazy_application_exception_is_contained(self):
        def lazy(env, sr):
            raise RuntimeError("sensitive")
            yield b""
        g = self.guard(app=lazy)
        status, _, body = call_wsgi(g)
        self.assertEqual(status, 500)
        self.assertNotIn(b"sensitive", body)

    def test_failed_log_write_does_not_break_chain(self):
        path = str(Path(self.tmp.name) / "audit.jsonl")
        audit = AuditLog(path)
        with patch("builtins.open", side_effect=OSError("disk unavailable")):
            audit.write(event="unwritten")
        audit.write(event="written")
        self.assertTrue(AuditLog.verify(path)[0])

    def test_integrity_does_not_write_through_directory_symlink(self):
        root = Path(self.tmp.name) / "root"
        outside = Path(self.tmp.name) / "outside"
        root.mkdir(); outside.mkdir()
        (root / "sub").mkdir()
        (root / "sub" / "file").write_text("trusted")
        (outside / "file").write_text("untouched")
        ig = IntegrityGuard([root], str(Path(self.tmp.name) / "vault"), secret=b"x"*32)
        ig.snapshot()
        (root / "sub" / "file").unlink()
        (root / "sub").rmdir()
        (root / "sub").symlink_to(outside, target_is_directory=True)
        ig.scan_and_heal()
        self.assertEqual((outside / "file").read_text(), "untouched")
        self.assertFalse((root / "sub").is_symlink())

    def test_attack_cli_rejects_external_and_non_http(self):
        from albo3d import attack_url
        with patch("urllib.request.build_opener") as opener:
            for url in ("https://example.invalid", "file://127.0.0.1/abc", "http://127.0.0.1@example.invalid"):
                self.assertEqual(attack_url(url), 2)
            opener.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
