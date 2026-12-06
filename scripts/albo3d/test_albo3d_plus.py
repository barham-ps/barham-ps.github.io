# -*- coding: utf-8 -*-
import json
import os
import tempfile
import unittest
from pathlib import Path

import albo3d
from albo3d import AuditLog, Config, call_wsgi, demo_app
from albo3d_plus import (BehaviorModel, HoneyTokens, PackError, RequestSigner, RulePackManager,
                         SQLiteStore, SharedReputation, apply_rules, build, make_pack, verify_pack)

SECRET = b"p" * 32


class Clock:
    def __init__(self, t=2_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def text_app(body: bytes, ctype="text/plain; charset=utf-8", status="200 OK"):
    def app(environ, sr):
        sr(status, [("Content-Type", ctype), ("Content-Length", str(len(body)))])
        return [body]
    return app


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = Clock()
        saved = list(albo3d.RULES)
        self.addCleanup(lambda: albo3d.RULES.__setitem__(slice(None), saved))

    def cfg(self, **over):
        return Config(clock=self.clock, secret=SECRET,
                      log_path=os.path.join(self.tmp.name, "audit.jsonl"), **over)

    def audit_text(self):
        p = os.path.join(self.tmp.name, "audit.jsonl")
        return Path(p).read_text(encoding="utf-8") if os.path.exists(p) else ""


class TestSharedState(Base):
    def test_ban_shared_between_instances(self):
        db = os.path.join(self.tmp.name, "state.db")
        g1 = build(demo_app, self.cfg(), store_path=db)
        g2 = build(demo_app, self.cfg(), store_path=db)   # «عملية» أخرى
        self.assertEqual(call_wsgi(g1, path="/.env")[0], 403)
        self.assertEqual(call_wsgi(g2, path="/")[0], 403)
        self.assertEqual(call_wsgi(g2, path="/", ip="198.51.100.50")[0], 200)

    def test_shared_reputation_decay_and_escalation(self):
        db = os.path.join(self.tmp.name, "state.db")
        g = build(demo_app, self.cfg(), store_path=db)
        call_wsgi(g, path="/.env")
        self.clock.advance(301)
        self.assertEqual(call_wsgi(g)[0], 429)        # تحت المراقبة بعد انتهاء الحظر
        call_wsgi(g, path="/.env")
        self.clock.advance(301)
        self.assertEqual(call_wsgi(g)[0], 403)        # الحظر الثاني أطول
        self.clock.advance(1600)
        self.assertNotEqual(call_wsgi(g)[0], 403)

    def test_under_attack_shared(self):
        db = os.path.join(self.tmp.name, "state.db")
        g1 = build(demo_app, self.cfg(), store_path=db)
        g2 = build(demo_app, self.cfg(), store_path=db)
        for i in range(25):
            call_wsgi(g1, path="/.env", ip=f"203.0.113.{i + 1}")
        self.assertTrue(g2.guard.rep.under_attack())


class TestBehavior(Base):
    def test_machine_timing_flagged(self):
        g = build(demo_app, self.cfg())
        for _ in range(14):
            call_wsgi(g, path="/home")
            self.clock.advance(1.0)
        self.assertGreater(g.guard.rep.score("198.51.100.7"), 10)
        self.assertIn('"event":"behavior"', self.audit_text())

    def test_human_like_not_flagged(self):
        g = build(demo_app, self.cfg())
        gaps = [0.7, 4.1, 1.3, 9.0, 2.2, 6.5, 0.9, 12.0, 3.3, 1.1, 7.7, 2.8, 5.0, 0.6]
        for gp in gaps:
            call_wsgi(g, path="/home")
            self.clock.advance(gp)
        self.assertLess(g.guard.rep.score("198.51.100.7"), 1)

    def test_error_storm(self):
        g = build(text_app(b"nf", status="404 Not Found"), self.cfg())
        for i in range(14):
            call_wsgi(g, path=f"/missing{i}")
            self.clock.advance(0.5 + (i % 3))
        self.assertGreaterEqual(g.guard.rep.score("198.51.100.7"), 20)

    def test_static_exempt(self):
        g = build(demo_app, self.cfg())
        for _ in range(30):
            call_wsgi(g, path="/static/app.js")
            self.clock.advance(0.5)
        self.assertEqual(g.guard.rep.score("198.51.100.7"), 0)


class TestHoneyTokens(Base):
    def test_token_in_cookie_query_body(self):
        ht = HoneyTokens(SECRET)
        tok = ht.mint("db-decoy")
        g = build(demo_app, self.cfg(), honey=ht)
        self.assertEqual(call_wsgi(g, headers={"Cookie": f"s={tok}"}, ip="198.51.100.1")[0], 403)
        self.assertEqual(call_wsgi(g, query=f"key={tok}", ip="198.51.100.2")[0], 403)
        self.assertEqual(call_wsgi(g, method="POST", body=json.dumps({"k": tok}).encode(),
                                   content_type="application/json", ip="198.51.100.3")[0], 403)
        self.assertEqual(call_wsgi(g, query="key=%68x_%32%34", ip="198.51.100.4")[0], 200)
        self.assertIn("honeytoken:db-decoy", self.audit_text())

    def test_token_means_immediate_ban(self):
        ht = HoneyTokens(SECRET)
        tok = ht.mint("env-decoy")
        g = build(demo_app, self.cfg(), honey=ht)
        call_wsgi(g, query=f"k={tok}")
        r = call_wsgi(g)
        self.assertEqual(r[0], 403)
        self.assertEqual(json.loads(r[2])["error"], "banned")

    def test_unknown_lookalike_ignored(self):
        ht = HoneyTokens(SECRET)
        ht.mint("x")
        g = build(demo_app, self.cfg(), honey=ht)
        self.assertEqual(call_wsgi(g, query="k=hx_" + "a" * 24)[0], 200)


class TestSigner(Base):
    def setUp(self):
        super().setUp()
        self.signer = RequestSigner(b"api-key", ("/api/admin",), clock=self.clock)
        self.g = build(demo_app, self.cfg(), signer=self.signer, behavior=False)
        self.body = b'{"action":"delete","id":7}'

    def req(self, ip, hdrs, body=None, path="/api/admin/users"):
        return call_wsgi(self.g, method="POST", path=path, body=self.body if body is None else body,
                         headers=hdrs, content_type="application/json", ip=ip)[0]

    def test_valid_passes(self):
        h = self.signer.sign("POST", "/api/admin/users", "", self.body)
        self.assertEqual(self.req("198.51.100.1", h), 200)

    def test_tampered_body_rejected(self):
        h = self.signer.sign("POST", "/api/admin/users", "", self.body)
        self.assertEqual(self.req("198.51.100.2", h, body=b'{"action":"delete","id":8}'), 403)

    def test_replay_rejected(self):
        h = self.signer.sign("POST", "/api/admin/users", "", self.body)
        self.assertEqual(self.req("198.51.100.3", h), 200)
        self.assertEqual(self.req("198.51.100.4", h), 403)

    def test_stale_and_missing_rejected(self):
        old = self.signer.sign("POST", "/api/admin/users", "", self.body, now=self.clock() - 1000)
        self.assertEqual(self.req("198.51.100.5", old), 403)
        self.assertEqual(self.req("198.51.100.6", {}), 403)

    def test_other_paths_unaffected(self):
        self.assertEqual(call_wsgi(self.g, path="/public", ip="198.51.100.8")[0], 200)

    def test_shared_nonce_store_across_instances(self):
        db = os.path.join(self.tmp.name, "n.db")
        s1 = RequestSigner(b"k", ("/api",), clock=self.clock)
        s2 = RequestSigner(b"k", ("/api",), clock=self.clock)
        g1 = build(demo_app, self.cfg(), store_path=db, signer=s1, behavior=False)
        g2 = build(demo_app, self.cfg(), store_path=db, signer=s2, behavior=False)
        h = s1.sign("GET", "/api/x", "", b"")
        self.assertEqual(call_wsgi(g1, path="/api/x", headers=h, ip="198.51.100.11")[0], 200)
        self.assertEqual(call_wsgi(g2, path="/api/x", headers=h, ip="198.51.100.12")[0], 403)


class TestRulePacks(Base):
    rule = {"category": "custom", "name": "custom-evilcorp", "pattern": r"evilcorp-payload\d+", "weight": 60}

    def test_signed_pack_applies(self):
        g = build(demo_app, self.cfg(), behavior=False)
        self.assertEqual(call_wsgi(g, query="q=evilcorp-payload42")[0], 200)
        apply_rules(verify_pack(make_pack([self.rule], 1, SECRET), SECRET, 0))
        self.assertEqual(call_wsgi(g, query="q=evilcorp-payload42", ip="198.51.100.2")[0], 403)

    def test_bad_signature_and_rollback(self):
        pack = make_pack([self.rule], 5, SECRET)
        pack["payload"]["rules"][0]["weight"] = 1          # تلاعب
        with self.assertRaises(PackError):
            verify_pack(pack, SECRET)
        with self.assertRaises(PackError):
            verify_pack(make_pack([self.rule], 3, SECRET), SECRET, min_version=3)
        with self.assertRaises(PackError):
            verify_pack(make_pack([self.rule], 3, SECRET), b"x" * 32)

    def test_unsafe_patterns_rejected(self):
        for pat in (r"(a+)+$", r"(a|aa)+", r"(.*a){10}", r"(x)\1"):
            bad = dict(self.rule, pattern=pat)
            with self.assertRaises(PackError, msg=pat):
                verify_pack(make_pack([bad], 1, SECRET), SECRET)
        with self.assertRaises(PackError):
            verify_pack(make_pack([dict(self.rule, weight=500)], 1, SECRET), SECRET)
        with self.assertRaises(PackError):
            verify_pack(make_pack([dict(self.rule, name="Bad Name!")], 1, SECRET), SECRET)

    def test_manager_reload_and_corrupt_keeps_old(self):
        path = os.path.join(self.tmp.name, "pack.json")
        Path(path).write_text(json.dumps(make_pack([self.rule], 1, SECRET)), encoding="utf-8")
        m = RulePackManager(path, SECRET)
        self.assertTrue(m.reload())
        self.assertEqual(m.version, 1)
        self.assertIn("custom-evilcorp", [r.name for r in albo3d.RULES])
        Path(path).write_text("{ not json", encoding="utf-8")
        os.utime(path, (m._mtime + 5, m._mtime + 5))
        with self.assertRaises(Exception):
            m.reload()
        self.assertIn("custom-evilcorp", [r.name for r in albo3d.RULES])


class TestOutbound(Base):
    def run_app(self, body, ctype="text/plain; charset=utf-8"):
        g = build(text_app(body, ctype), self.cfg(), behavior=False)
        return call_wsgi(g)

    def test_traceback_blocked(self):
        status, _, body = self.run_app(b'Traceback (most recent call last):\n  File "/srv/app.py"')
        self.assertEqual(status, 500)
        self.assertNotIn(b"Traceback", body)
        self.assertIn('"event":"dlp-block"', self.audit_text())
        self.assertNotIn("srv/app.py", self.audit_text())   # المحتوى لا يُسجَّل

    def test_secrets_and_sql_errors_blocked(self):
        for leak in (b"key=" + b"AKIA" + b"ABCDEFGHIJKLMNOP", b"-----BEGIN RSA PRIVATE KEY-----",
                     b"You have an error in your SQL syntax near", b"ORA-00933: bad",
                     b"$2b$12$" + b"a" * 53):
            self.assertEqual(self.run_app(leak)[0], 500, leak)

    def test_json_leak_blocked_clean_passes(self):
        self.assertEqual(self.run_app(b'{"e":"SQLSTATE[42S02]"}', "application/json")[0], 500)
        status, _, body = self.run_app(json.dumps({"msg": "مرحبا"}, ensure_ascii=False).encode(),
                                       "application/json")
        self.assertEqual(status, 200)
        self.assertIn("مرحبا".encode(), body)

    def test_binary_and_large_pass_through(self):
        self.assertEqual(self.run_app(b"AKIA" + b"ABCDEFGHIJKLMNOP", "application/octet-stream")[0], 200)
        big = b"x" * 2_100_000
        status, _, body = self.run_app(big)
        self.assertEqual((status, len(body)), (200, len(big)))


class TestPlusHardening(Base):
    def test_allowlisted_signed_route_still_requires_signature(self):
        s = RequestSigner(SECRET, ("/api/admin",), clock=self.clock)
        g = build(demo_app, self.cfg(allowlist=("198.51.100.0/24",)), signer=s, behavior=False)
        self.assertEqual(call_wsgi(g, path="/api/admin")[0], 403)
        h = s.sign("GET", "/api/admin", "", b"")
        self.assertEqual(call_wsgi(g, path="/api/admin", headers=h)[0], 200)

    def test_signature_invalid_unicode_and_large_fields(self):
        s = RequestSigner(SECRET, ("/api",), clock=self.clock)
        g = build(demo_app, self.cfg(), signer=s, behavior=False)
        for i, key, val in ((1,"X-Albo3d-Sig","é"), (2,"X-Albo3d-Ts","9"*5000), (3,"X-Albo3d-Nonce","é")):
            h = s.sign("GET", "/api", "", b"")
            h[key] = val
            self.assertEqual(call_wsgi(g, path="/api", headers=h, ip=f"192.0.2.{i}")[0], 403)

    def test_signer_denies_even_if_generic_threshold_raised(self):
        s = RequestSigner(SECRET, ("/api",), clock=self.clock)
        g = build(demo_app, self.cfg(deny_hit=150, block_score=200), signer=s, behavior=False)
        self.assertEqual(call_wsgi(g, path="/api")[0], 403)

    def test_honeytoken_mandatory_on_allowlist(self):
        h = HoneyTokens(SECRET)
        tok = h.mint("test-decoy")
        g = build(demo_app, self.cfg(allowlist=("198.51.100.0/24",)), honey=h)
        self.assertEqual(call_wsgi(g, query=f"v={tok}")[0], 403)

    def test_shared_pow_replay_denied(self):
        db = os.path.join(self.tmp.name, "pow.db")
        a = build(demo_app, self.cfg(), store_path=db)
        b = build(demo_app, self.cfg(), store_path=db)
        ip = "198.51.100.7"
        ch = a.guard.pow.issue(ip)
        sol = str(albo3d.ProofOfWork.solve(ch, 2))
        self.assertTrue(a.guard.pow.verify(ip,ch,sol,2))
        self.assertFalse(b.guard.pow.verify(ip,ch,sol,2))

    def test_shared_audit_chain(self):
        a, b = AuditLog(self.cfg().log_path), AuditLog(self.cfg().log_path)
        a.write(event="a")
        b.write(event="b")
        a.write(event="c")
        self.assertTrue(AuditLog.verify(self.cfg().log_path)[0])

    def test_database_unavailable_fails_closed(self):
        from unittest.mock import patch
        s = RequestSigner(SECRET, ("/api",), clock=self.clock)
        g = build(demo_app, self.cfg(), signer=s)
        h = s.sign("GET", "/api", "", b"")
        with patch.object(s.nonces, "use_nonce", side_effect=RuntimeError("private secret")):
            status, _, body = call_wsgi(g, path="/api", headers=h)
        self.assertEqual(status, 503)
        self.assertNotIn(b"private secret", body)

    def test_sqlite_outage_returns_generic_503(self):
        from unittest.mock import patch
        import sqlite3
        for behavior in (True, False):
            g = build(demo_app, self.cfg(), store_path=os.path.join(self.tmp.name, "outage.db"), behavior=behavior)
            with patch.object(g.guard.rep,"banned_for",side_effect=sqlite3.OperationalError("private db path")):
                status, _, body = call_wsgi(g)
            self.assertEqual(status,503)
            self.assertNotIn(b"private db path",body)

    def test_dlp_monitor_flags_without_blocking(self):
        g = build(text_app(b"SQLSTATE[42S02]"), self.cfg(enforce=False), behavior=False)
        self.assertEqual(call_wsgi(g)[0], 200)
        self.assertIn("dlp-flag", self.audit_text())
        self.assertNotIn("SQLSTATE", self.audit_text())

    def test_wsgi_write_and_yield_preserved_in_order(self):
        def app(env, sr):
            write = sr("200 OK", [("Content-Type", "text/plain")])
            write(b"one")
            yield b"two"
            write(b"three")
            yield b"four"
        self.assertEqual(call_wsgi(build(app,self.cfg(),behavior=False))[2], b"onetwothreefour")

    def test_dlp_split_leak_and_write_callback(self):
        def app(env,sr):
            write = sr("200 OK", [("Content-Type", "text/plain")])
            write(b"SQL")
            yield b"STATE[42S02]"
        self.assertEqual(call_wsgi(build(app,self.cfg(),behavior=False))[0],500)

    def test_rule_pack_restart_prevents_rollback(self):
        path = Path(self.tmp.name) / "rules.json"
        path.write_text(json.dumps(make_pack([TestRulePacks.rule], 4, SECRET)))
        m = RulePackManager(str(path), SECRET)
        self.assertTrue(m.reload())
        self.assertTrue(RulePackManager(str(path), SECRET).reload())
        path.write_text(json.dumps(make_pack([TestRulePacks.rule], 3, SECRET)))
        with self.assertRaises(PackError):
            RulePackManager(str(path), SECRET).reload()

    def test_rule_pack_duplicate_and_non_ascii_signature(self):
        with self.assertRaises(PackError):
            verify_pack(make_pack([TestRulePacks.rule]*2, 1, SECRET), SECRET)
        p = make_pack([TestRulePacks.rule], 1, SECRET)
        p["sig"] = "é"*64
        with self.assertRaises(PackError):
            verify_pack(p, SECRET)

    def test_nonce_shared_between_real_processes(self):
        import subprocess, sys
        db = os.path.join(self.tmp.name, "process.db")
        code = "from albo3d_plus import SQLiteStore; import sys; s=SQLiteStore(sys.argv[1]); print(s.use_nonce('synthetic',s.clock()+60))"
        a = subprocess.check_output([sys.executable,"-c",code,db], text=True).strip()
        b = subprocess.check_output([sys.executable,"-c",code,db], text=True).strip()
        self.assertEqual((a,b),("True","False"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
