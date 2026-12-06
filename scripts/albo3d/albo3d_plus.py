# -*- coding: utf-8 -*-
"""
البعد القاطع – الاعتدال  |  الطبقات المتقدمة (v2)
=================================================
فوق albo3d.py، بلا اعتماديات خارجية:

  SQLiteStore / SharedReputation  حالة مشتركة بين عدة عمليات/خوادم (سمعة، حظر، nonces)
  BehaviorModel                   كشف سلوكي: توقيت آلي، تعداد مسارات، عاصفة أخطاء
  HoneyTokens                     أسرار فخّ: ظهور أي منها في طلب = اختراق/تسريب مؤكد
  RequestSigner                   توقيع طلبات الواجهات الحساسة + منع إعادة التشغيل (replay)
  RulePack*                       حزم قواعد WAF موقّعة بإصدارات (ضد التراجع) وتحميل ساخن
  OutboundGuard                   حراسة المخرجات (DLP): لا تسريب مفاتيح/Traceback/أخطاء SQL

الاستخدام:
    app = build(your_app, Config(...), store_path="/var/lib/albo3d/state.db",
                honey=HoneyTokens(secret), signer=RequestSigner(api_key, ("/api/admin",)))
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import tempfile
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable, Optional

import albo3d
from albo3d import Albo3d, Config, Reputation, Rule, RULES, ProofOfWork, _deep_unquote, fcntl

__all__ = ["build", "Plus", "SQLiteStore", "SharedReputation", "BehaviorModel", "HoneyTokens",
           "RequestSigner", "MemoryNonces", "RulePackManager", "PackError", "make_pack",
           "verify_pack", "apply_rules", "OutboundGuard"]


# ─────────────────────── حالة مشتركة عبر العمليات ───────────────────────
class SQLiteStore:
    """SQLite بوضع WAL: يسمح لعدة عمليات (gunicorn workers) بمشاركة السمعة والحظر."""

    def __init__(self, path: str, clock: Callable[[], float] = time.time):
        if not path or str(path) == ":memory:":
            raise ValueError("shared store requires a local filesystem database")
        self.path, self.clock, self._local = path, clock, threading.local()
        c = self._conn()
        c.executescript("""
            CREATE TABLE IF NOT EXISTS scores(ip TEXT PRIMARY KEY, score REAL, ts REAL);
            CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, until REAL);
            CREATE TABLE IF NOT EXISTS strikes(ip TEXT PRIMARY KEY, n INTEGER, last REAL);
            CREATE TABLE IF NOT EXISTS recent_bans(ts REAL);
            CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, exp REAL);
            CREATE INDEX IF NOT EXISTS nonce_exp ON nonces(exp);
            CREATE INDEX IF NOT EXISTS recent_ban_ts ON recent_bans(ts);
        """)

    def _conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "c", None)
        if c is not None and getattr(self._local, "pid", None) != os.getpid():
            c.close()
            c = None
        if c is None:
            c = sqlite3.connect(self.path, timeout=5, isolation_level=None)
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.c = c
            self._local.pid = os.getpid()
        return c

    @contextmanager
    def tx(self):
        c = self._conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            yield c
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise

    def use_nonce(self, nonce: str, exp: float) -> bool:
        """True إن كان الـnonce جديدًا (يُسجَّل)، False إن سبق استخدامه."""
        now = self.clock()
        if not math.isfinite(exp) or exp <= now:
            return False
        with self.tx() as c:
            c.execute("DELETE FROM nonces WHERE exp <= ?", (now,))
            try:
                c.execute("INSERT INTO nonces VALUES(?,?)", (nonce, exp))
            except sqlite3.IntegrityError:
                return False
            return True


class MemoryNonces:
    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock, self._d, self._lock = clock, {}, threading.Lock()

    def use_nonce(self, nonce: str, exp: float) -> bool:
        with self._lock:
            now = self.clock()
            if not math.isfinite(exp) or exp <= now:
                return False
            for k in [k for k, v in self._d.items() if v <= now]:
                del self._d[k]
            if nonce in self._d:
                return False
            self._d[nonce] = exp
            return True


class SharedReputation(Reputation):
    """نفس واجهة Reputation لكن الحالة في SQLite المشترك."""

    def __init__(self, cfg: Config, store: SQLiteStore):
        super().__init__(cfg)
        self.store = store

    def _dec(self, s: float, t: float, now: float) -> float:
        return max(0.0, s - max(0.0, now - t) * self.cfg.decay_per_min / 60.0)

    def _prune_shared(self, c, now: float) -> None:
        # Preserve live bans and scores still decaying; purge expired history.
        c.execute("DELETE FROM bans WHERE until <= ?", (now,))
        c.execute("DELETE FROM strikes WHERE last < ?", (now - 2 * 86400,))
        if self.cfg.decay_per_min > 0:
            c.execute("DELETE FROM scores WHERE ts <= ? AND score <= (? - ts) * ? / 60.0",
                      (now - 86400, now, self.cfg.decay_per_min))

    def _read(self, c, ip: str, now: float) -> float:
        row = c.execute("SELECT score, ts FROM scores WHERE ip=?", (ip,)).fetchone()
        return self._dec(row[0], row[1], now) if row else 0.0

    def score(self, ip: str) -> float:
        now = self.cfg.clock()
        with self.store.tx() as c:
            return self._read(c, ip, now)

    def add(self, ip: str, pts: float) -> float:
        now = self.cfg.clock()
        with self.store.tx() as c:
            s = self._read(c, ip, now) + pts
            c.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?)", (ip, s, now))
            return s

    def scale(self, ip: str, factor: float) -> float:
        now = self.cfg.clock()
        with self.store.tx() as c:
            s = self._read(c, ip, now) * factor
            c.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?)", (ip, s, now))
            return s

    def banned_for(self, ip: str) -> float:
        now = self.cfg.clock()
        with self.store.tx() as c:
            row = c.execute("SELECT until FROM bans WHERE ip=?", (ip,)).fetchone()
            if not row:
                return 0.0
            if row[0] <= now:
                c.execute("DELETE FROM bans WHERE ip=?", (ip,))
                return 0.0
            return row[0] - now

    def ban(self, ip: str) -> float:
        now = self.cfg.clock()
        with self.store.tx() as c:
            row = c.execute("SELECT n, last FROM strikes WHERE ip=?", (ip,)).fetchone()
            n = row[0] if row and now - row[1] <= 2 * 86400 else 0
            n += 1
            dur = self.cfg.ban_seconds[min(n - 1, len(self.cfg.ban_seconds) - 1)]
            c.execute("INSERT OR REPLACE INTO strikes VALUES(?,?,?)", (ip, n, now))
            c.execute("INSERT OR REPLACE INTO bans VALUES(?,?)", (ip, now + dur))
            c.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?)",
                      (ip, self.cfg.challenge_score + 10, now + dur))
            c.execute("INSERT INTO recent_bans VALUES(?)", (now,))
            self._prune_shared(c, now)
            return dur

    def under_attack(self) -> bool:
        now = self.cfg.clock()
        with self.store.tx() as c:
            c.execute("DELETE FROM recent_bans WHERE ts < ?", (now - 60,))
            n = c.execute("SELECT COUNT(*) FROM recent_bans").fetchone()[0]
            return n >= self.cfg.attack_bans_per_min


class SharedProofOfWork(ProofOfWork):
    """A solved challenge can be redeemed only once across local workers."""
    def __init__(self, cfg, store):
        super().__init__(cfg)
        self.store = store

    def verify(self, ip, challenge, solution, difficulty):
        return (super().verify(ip, challenge, solution, difficulty) and
                self.store.use_nonce("pow:" + hashlib.sha256(challenge.encode()).hexdigest(),
                                     self.cfg.clock() + self.cfg.pow_ttl))


# ───────────────────────── الكشف السلوكي ─────────────────────────
class BehaviorModel:
    """يتعلم من سلوك كل IP في نافذة 60 ثانية. يضيف نقاطًا (لا يحظر مباشرة)."""

    def __init__(self, clock: Callable[[], float] = time.time,
                 exempt_prefixes: Iterable[str] = ("/static/", "/assets/", "/favicon.ico")):
        self.clock, self.exempt = clock, tuple(exempt_prefixes)
        self._h: "dict[str, deque]" = {}
        self._cool: "dict[str, float]" = {}
        self._lock = threading.Lock()

    def exempted(self, path: str) -> bool:
        return path.startswith(self.exempt)

    def analyze(self, ip: str) -> "tuple[int, list[str]]":
        now = self.clock()
        with self._lock:
            h = [e for e in self._h.get(ip, ()) if now - e[0] <= 60]
            if len(h) < 10 or now - self._cool.get(ip, -1e9) < 30:
                return 0, []
            pts, sig = 0, []
            ts = [e[0] for e in h]
            gaps = [b - a for a, b in zip(ts, ts[1:])]
            mean = sum(gaps) / len(gaps)
            if mean > 0 and len(h) >= 12 and mean < 5:
                cv = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps)) / mean
                if cv < 0.15:
                    pts += 15
                    sig.append("machine-timing")
            paths = [e[1] for e in h]
            if len(h) >= 20 and len(set(paths)) / len(paths) > 0.9:
                pts += 15
                sig.append("path-enumeration")
            errs = sum(1 for e in h if 400 <= e[2] < 500)
            if errs >= 10 and errs / len(h) >= 0.6:
                pts += 25
                sig.append("error-storm")
            if pts:
                self._cool[ip] = now
            return pts, sig

    def record(self, ip: str, path: str, status: int) -> None:
        now = self.clock()
        with self._lock:
            self._h.setdefault(ip, deque(maxlen=200)).append((now, hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest(), status))
            if len(self._h) > 50_000:
                for k in [k for k, d in self._h.items() if now - d[-1][0] > 120]:
                    self._h.pop(k, None)
                    self._cool.pop(k, None)
                while len(self._h) > 50_000:
                    k = next(iter(self._h))
                    self._h.pop(k, None)
                    self._cool.pop(k, None)


class Plus:
    """الطبقة الخارجية: تغذّي النموذج السلوكي وتمرّر الطلب للحارس."""

    def __init__(self, guard: Albo3d, behavior: Optional[BehaviorModel] = None):
        self.guard, self.behavior = guard, behavior

    def __call__(self, environ, start_response):
        g, b = self.guard, self.behavior
        if b is None:
            try:
                return g(environ, start_response)
            except sqlite3.Error as exc:
                g.audit.write(event="state-unavailable", error=type(exc).__name__)
                return g._respond(start_response, 503, {"error": "security-unavailable"})
        ip, path = g._client_ip(environ), environ.get("PATH_INFO", "/")
        track = not b.exempted(path) and not g._allowlisted(ip)
        if track:
            pts, sig = b.analyze(ip)
            if pts:
                try:
                    g.rep.add(ip, pts)
                except sqlite3.Error as exc:
                    g.audit.write(event="state-unavailable", error=type(exc).__name__)
                    return g._respond(start_response, 503, {"error": "security-unavailable"})
                g.audit.write(event="behavior", ip=ip, points=pts, signals=sig)
        recorded = False

        def sr(st, headers, exc_info=None):
            nonlocal recorded
            result = start_response(st, headers, exc_info)
            if track and not recorded:
                b.record(ip, path, int(st.split()[0]))
                recorded = True
            return result

        try:
            return g(environ, sr)
        except sqlite3.Error as exc:
            if recorded:
                raise
            g.audit.write(event="state-unavailable", error=type(exc).__name__)
            return g._respond(start_response, 503, {"error": "security-unavailable"})


# ───────────────────────── أسرار الفخ ─────────────────────────
class HoneyTokens:
    """ازرع هذه الأسرار في أماكن لا يلمسها مستخدم شرعي: ملف .env مزيّف، صف قاعدة بيانات
    طُعم، تعليق في الشيفرة، مستند وهمي. أي ظهور لها في طلب = تسريب مؤكد → حظر فوري."""
    PATTERN = re.compile(r"hx_[0-9a-f]{24}")

    def __init__(self, secret: bytes):
        self.secret, self._tokens = secret, {}

    def mint(self, label: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", label):
            raise ValueError("use a non-sensitive decoy label")
        tok = "hx_" + hmac.new(self.secret, label.encode(), "sha256").hexdigest()[:24]
        self._tokens[tok] = label
        return tok

    def scanner(self, environ, body: bytes) -> "dict[str, int]":
        hay = [environ.get("QUERY_STRING", ""), environ.get("PATH_INFO", "")]
        hay += [v for k, v in environ.items() if k.startswith("HTTP_") and isinstance(v, str)]
        if body:
            hay.append(body.decode("utf-8", "replace"))
        for text in hay:
            for m in self.PATTERN.finditer(_deep_unquote(text)):
                label = self._tokens.get(m.group(0))
                if label:
                    return {f"honeytoken:{label}": 100}
        return {}

    __call__ = scanner


# ───────────────────── توقيع الطلبات ومنع إعادة التشغيل ─────────────────────
class RequestSigner:
    """للمسارات الحساسة: HMAC على (الطريقة، المسار، الاستعلام، الوقت، nonce، تجزئة الجسم).
    أي تعديل، أو إعادة إرسال، أو طلب قديم = رفض."""

    def __init__(self, key: bytes, prefixes: Iterable[str], nonces=None,
                 clock: Callable[[], float] = time.time, skew: int = 300):
        if not key or skew <= 0:
            raise ValueError("signing key and positive clock skew required")
        self.key, self.prefixes, self.clock, self.skew = key, tuple(prefixes), clock, skew
        self.nonces = nonces or MemoryNonces(clock)

    def _mac(self, method, path, query, ts, nonce, body: bytes) -> str:
        msg = "\n".join([method.upper(), path, query, str(ts), nonce, hashlib.sha256(body).hexdigest()])
        return hmac.new(self.key, msg.encode(), "sha256").hexdigest()

    def sign(self, method, path, query, body: bytes, now: Optional[float] = None,
             nonce: Optional[str] = None) -> "dict[str, str]":
        ts = int(self.clock() if now is None else now)
        nonce = nonce or secrets.token_hex(12)
        return {"X-Albo3d-Ts": str(ts), "X-Albo3d-Nonce": nonce,
                "X-Albo3d-Sig": self._mac(method, path, query, ts, nonce, body)}

    def __call__(self, environ, body: bytes) -> "dict[str, int]":
        path = environ.get("PATH_INFO", "/")
        if not path.startswith(self.prefixes):
            return {}
        ts, nonce, sig = (environ.get("HTTP_X_ALBO3D_TS"), environ.get("HTTP_X_ALBO3D_NONCE"),
                          environ.get("HTTP_X_ALBO3D_SIG"))
        if not (ts and nonce and sig):
            return {"sig-missing": 60}
        if not (isinstance(ts, str) and re.fullmatch(r"[0-9]{1,16}", ts)
                and isinstance(nonce, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", nonce)
                and isinstance(sig, str) and re.fullmatch(r"[0-9a-f]{64}", sig)):
            return {"sig-invalid": 60}
        tsi = int(ts)
        if str(tsi) != ts or any(c in path + environ.get("QUERY_STRING", "") for c in "\r\n"):
            return {"sig-invalid": 60}
        want = self._mac(environ.get("REQUEST_METHOD", "GET"), path,
                         environ.get("QUERY_STRING", ""), tsi, nonce, body)
        if not hmac.compare_digest(want, sig):
            return {"sig-invalid": 60}
        now = self.clock()
        if abs(now - tsi) > self.skew:
            return {"sig-stale": 60}
        if not self.nonces.use_nonce("req:" + hashlib.sha256(nonce.encode()).hexdigest(), now + 2 * self.skew):
            return {"sig-replay": 60}
        return {}


# ───────────────────────── حزم القواعد الموقّعة ─────────────────────────
class PackError(Exception):
    pass


_NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[*+{|](?:[^()\\]|\\.)*\)\s*[*+{]")
_BACKREF = re.compile(r"\\[1-9]|\(\?P=")
_NAME = re.compile(r"^[a-z0-9_.:-]{3,64}$")


def _canon(o) -> str:
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def make_pack(rules: "list[dict]", version: int, secret: bytes) -> dict:
    payload = json.loads(_canon({"version": int(version), "rules": rules}))  # نسخة مستقلة
    return {"payload": payload,
            "sig": hmac.new(secret, _canon(payload).encode(), "sha256").hexdigest()}


def verify_pack(pack: dict, secret: bytes, min_version: int = 0) -> "list[Rule]":
    """يتحقق من التوقيع، ومن أن الإصدار أحدث (منع التراجع لقواعد أضعف)، ومن سلامة كل قاعدة.
    تنبيه: الفحص ضد ReDoS تقريبي (يرفض التكرار المتداخل والمراجع الخلفية)."""
    if not isinstance(pack, dict):
        raise PackError("malformed pack")
    payload, sig = pack.get("payload"), pack.get("sig")
    if not isinstance(payload, dict) or not isinstance(sig, str) or not re.fullmatch(r"[0-9a-f]{64}", sig):
        raise PackError("malformed pack")
    want = hmac.new(secret, _canon(payload).encode(), "sha256").hexdigest()
    if not hmac.compare_digest(want, sig):
        raise PackError("bad signature")
    version, defs = payload.get("version"), payload.get("rules")
    if type(version) is not int or not isinstance(defs, list) or len(defs) > 256:
        raise PackError("malformed version or rules")
    if version <= min_version:
        raise PackError("version not newer (rollback/replay)")
    out = []
    names = set()
    for r in defs:
        try:
            cat, name, pat, w = str(r["category"])[:32], str(r["name"]), str(r["pattern"]), int(r["weight"])
        except (KeyError, ValueError, TypeError):
            raise PackError("malformed rule")
        if not _NAME.fullmatch(name) or name in names or not 1 <= w <= 100 or not 1 <= len(pat) <= 400:
            raise PackError(f"invalid rule {name!r}")
        names.add(name)
        if _NESTED_QUANT.search(pat) or _BACKREF.search(pat):
            raise PackError(f"unsafe pattern in {name!r}")
        try:
            out.append(Rule(cat, name, re.compile(pat, re.I | re.S), w))
        except re.error:
            raise PackError(f"bad regex in {name!r}")
    return out


def apply_rules(rules: "list[Rule]") -> None:
    names = {r.name for r in rules}
    RULES[:] = [r for r in RULES if r.name not in names] + list(rules)


class RulePackManager:
    def __init__(self, path: str, secret: bytes):
        self.path, self.secret, self.version, self._mtime = path, secret, 0, 0.0
        self._stop = threading.Event()
        self._lock = threading.Lock()
        # Store outside public content; operator must protect both files against rollback.
        self._state = Path(str(path) + ".version")
        self._loaded = False

    @contextmanager
    def _checkpoint_lock(self):
        # POSIX workers serialize the read/update of the signed version checkpoint.
        with open(str(self._state) + ".lock", "a+b") as lock:
            if fcntl is not None:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            yield

    def reload(self) -> bool:
        with self._lock, self._checkpoint_lock():
            mt = os.path.getmtime(self.path)
            if mt == self._mtime and self._loaded:
                return False
            with open(self.path, "rb") as source:
                raw = source.read(512 * 1024 + 1)
            if len(raw) > 512 * 1024:
                raise PackError("pack exceeds size limit")
            pack = json.loads(raw)
            rules = verify_pack(pack, self.secret)
            version = pack["payload"]["version"]
            digest = hashlib.sha256(_canon(pack).encode()).hexdigest()
            floor, previous = self.version, None
            if self._state.exists():
                state = json.loads(self._state.read_text(encoding="utf-8"))
                payload, signature = state.get("payload"), state.get("sig")
                if not isinstance(payload, dict) or not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
                    raise PackError("invalid version checkpoint")
                want = hmac.new(self.secret, ("version:" + _canon(payload)).encode(), "sha256").hexdigest()
                if not hmac.compare_digest(want, signature) or type(payload.get("version")) is not int:
                    raise PackError("invalid version checkpoint")
                floor = max(floor, payload["version"])
                previous = payload.get("digest")
            if version < floor or (version == floor and (self._loaded or digest != previous)):
                raise PackError("version not newer (rollback/replay)")
            if version > floor:
                payload = {"version": version, "digest": digest}
                signature = hmac.new(self.secret, ("version:" + _canon(payload)).encode(), "sha256").hexdigest()
                fd, name = tempfile.mkstemp(prefix=".albo3d-version-", dir=self._state.parent)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as f:
                        f.write(_canon({"payload": payload, "sig": signature}))
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(name, self._state)
                finally:
                    Path(name).unlink(missing_ok=True)
            apply_rules(rules)
            self.version, self._mtime, self._loaded = version, mt, True
            return True

    def start(self, interval: float = 30.0) -> None:
        def loop():
            while not self._stop.wait(interval):
                try:
                    self.reload()
                except Exception:
                    pass  # حزمة فاسدة: تبقى القواعد الحالية
        threading.Thread(target=loop, daemon=True, name="albo3d-rulepack").start()

    def stop(self) -> None:
        self._stop.set()


# ───────────────────────── حراسة المخرجات (DLP) ─────────────────────────
LEAK_PATTERNS = {
    "aws-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "py-traceback": re.compile(r"Traceback \(most recent call last\)"),
    "sql-error": re.compile(r"you have an error in your sql syntax|SQLSTATE\[|psycopg2\.errors|"
                            r"\bORA-\d{5}\b|sqlite3\.OperationalError", re.I),
    "php-error": re.compile(r"(Fatal error|Warning):.{0,200} on line \d+", re.I | re.S),
    "password-hash": re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(id|i|d)\$"),
}


class _Closing:
    def __init__(self, it, src):
        self.it, self.src = it, src

    def __iter__(self):
        return iter(self.it)

    def close(self):
        if hasattr(self.src, "close"):
            self.src.close()


class OutboundGuard:
    """يقرأ الاستجابات النصية/JSON الصغيرة، فإن وجد تسريبًا يستبدلها بخطأ عام ويسجّل الحادثة
    (أنواع التسريب فقط، دون محتواه)."""
    SCAN_TYPES = ("text/", "json", "xml", "javascript")

    def __init__(self, app, audit=None, max_bytes: int = 2_000_000, enforce=True):
        self.app, self.audit, self.max_bytes, self.enforce = app, audit, max_bytes, enforce

    def __call__(self, environ, start_response):
        cap, pending = {}, []

        def sr(status, headers, exc_info=None):
            cap["a"] = (status, headers, exc_info)
            return pending.append  # WSGI write() bytes must not be dropped

        result = self.app(environ, sr)
        it, chunks, total, overflow = iter(result), [], 0, False
        def collect():
            nonlocal total
            for data in pending:
                chunks.append(data)
                total += len(data)
            pending.clear()

        try:
            collect()
            for c in it:
                collect()
                chunks.append(c)
                total += len(c)
                if total > self.max_bytes:
                    overflow = True
                    break
            collect()
            overflow = overflow or total > self.max_bytes
            status, headers, exc = cap["a"]
        except BaseException:
            if hasattr(result, "close"):
                result.close()
            raise
        ctype = next((v.lower() for k, v in headers if k.lower() == "content-type"), "")
        encoding = next((v.lower() for k, v in headers if k.lower() == "content-encoding"), "identity")
        if overflow or encoding != "identity" or not any(t in ctype for t in self.SCAN_TYPES):
            if self.audit and any(t in ctype for t in self.SCAN_TYPES):
                self.audit.write(event="dlp-skip", reason="size" if overflow else "encoding")
            start_response(status, headers, exc)
            def rest():
                yield from chunks
                for chunk in it:
                    yield from pending
                    pending.clear()
                    yield chunk
                yield from pending
                pending.clear()
            return _Closing(rest(), result)
        body = b"".join(chunks)
        if hasattr(result, "close"):
            result.close()
        text = body.decode("utf-8", "replace")
        kinds = [n for n, p in LEAK_PATTERNS.items() if p.search(text)]
        if kinds:
            if self.audit:
                self.audit.write(event="dlp-block" if self.enforce else "dlp-flag", kinds=kinds)
            if self.enforce:
                msg = json.dumps({"error": "internal", "message": "حدث خطأ داخلي"}, ensure_ascii=False).encode()
                start_response("500 Internal Server Error",
                               [("Content-Type", "application/json; charset=utf-8"),
                                ("Content-Length", str(len(msg))), ("Cache-Control", "no-store")])
                return [msg]
        start_response(status, headers, exc)
        return [body]


# ───────────────────────── التجميع ─────────────────────────
def build(app, cfg: Optional[Config] = None, *, store_path: Optional[str] = None,
          honey: Optional[HoneyTokens] = None, signer: Optional[RequestSigner] = None,
          behavior: bool = True, dlp: bool = True) -> Plus:
    cfg = cfg or Config()
    inner = OutboundGuard(app, enforce=cfg.enforce) if dlp else app
    guard = Albo3d(inner, cfg)
    if dlp:
        inner.audit = guard.audit
    store = None
    if store_path:
        store = SQLiteStore(store_path, cfg.clock)
        guard.rep = SharedReputation(cfg, store)
        guard.pow = SharedProofOfWork(cfg, store)
    if honey:
        guard.extra_scanners.append(honey.scanner)
    if signer:
        if store and isinstance(signer.nonces, MemoryNonces):
            signer.nonces = store  # nonces مشتركة بين العمليات
        guard.extra_scanners.append(signer)
    return Plus(guard, BehaviorModel(cfg.clock) if behavior else None)
