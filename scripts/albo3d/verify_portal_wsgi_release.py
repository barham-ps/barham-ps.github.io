"""Compare every release route through the real WSGI guard (monitor-only)."""
import json
import secrets
import sys
import tempfile
from pathlib import Path
from albo3d import call_wsgi, AuditLog
from portal_wsgi import make_portal, routes

def main(root):
    root = Path(root).resolve()
    with tempfile.TemporaryDirectory() as folder:
        state = Path(folder) / "state"
        app = make_portal(root, state, ("site.test",), secrets.token_bytes(32))
        for i, (route, name) in enumerate(sorted(routes().items())):
            status, headers, body = call_wsgi(app, path=route, ip=f"198.51.100.{i+1}")
            assert status == 200, (route, status)
            assert body == (root / name).read_bytes(), route
            assert "content-security-policy" in headers, route
        status, _, _ = call_wsgi(app, path="/scripts/albo3d/albo3d.py")
        assert status == 404
        log = state / "audit.jsonl"
        if log.exists():
            assert AuditLog.verify(str(log))[0]
            flags = sum(json.loads(l).get("event") == "dlp-flag" for l in log.read_text().splitlines())
        else:
            flags = 0
        print(f"Exact public WSGI routes verified: {len(routes())}; DLP monitor flags: {flags}")

if __name__ == "__main__":
    main(sys.argv[1])
