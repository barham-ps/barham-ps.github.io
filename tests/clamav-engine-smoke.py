"""Isolated real ClamAV/adapter test. Only artificial fixtures and a local test database."""
import hashlib
import http.client
import importlib.util
import json
import pathlib
import socket
import subprocess
import tempfile
import threading
import time

spec = importlib.util.spec_from_file_location("scanner", pathlib.Path(__file__).resolve().parents[1] / "scripts/private-av-scanner.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


def main():
    detected = b"synthetic harmless antivirus contract fixture v118"
    clean = b"synthetic clean antivirus contract fixture v118"
    with tempfile.TemporaryDirectory(prefix="av-") as folder:
        root = pathlib.Path(folder)
        db = root / "db"
        db.mkdir()
        # HDB format is mandated by ClamAV; MD5 serves solely as a local test signature.
        (db / "fixture.hdb").write_text(f"{hashlib.md5(detected, usedforsecurity=False).hexdigest()}:{len(detected)}:Synthetic.V118.Test\n")
        sock = root / "clamd.sock"
        cfg = root / "clamd.conf"
        cfg.write_text(f"Foreground yes\nLocalSocket {sock}\nLocalSocketMode 600\nDatabaseDirectory {db}\nMaxThreads 2\n")
        with (root / "engine.log").open("wb") as log:
            daemon = subprocess.Popen(["clamd", "--config-file=" + str(cfg)], stdout=log, stderr=log)
            try:
                for _ in range(100):
                    if daemon.poll() is not None:
                        raise RuntimeError("ClamAV test daemon stopped")
                    if sock.exists():
                        try:
                            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                                connection.settimeout(1)
                                connection.connect(str(sock))
                                connection.sendall(b"zPING\0")
                                if connection.recv(32) == b"PONG\0":
                                    break
                        except OSError:
                            pass
                    time.sleep(.2)
                else:
                    raise RuntimeError("ClamAV socket not ready")
                server = scanner.HTTPServer(("127.0.0.1", 0), scanner.Handler)
                server.auth = b"Bearer synthetic-only-fixture"
                server.clamd_socket = str(sock)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    for payload, expected in [(clean, "clean"), (detected, "infected")]:
                        digest = hashlib.sha256(payload).hexdigest()
                        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=20)
                        try:
                            conn.request("POST", "/scan", body=payload, headers={"Authorization":"Bearer synthetic-only-fixture", "X-Content-SHA256":digest})
                            response = conn.getresponse()
                            assert response.status == 200
                            assert json.loads(response.read()) == {"status":expected,"sha256":digest,"engine":"ClamAV"}
                        finally:
                            conn.close()
                    print("Real local ClamAV engine + private adapter: clean and synthetic detected signature verified.")
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=2)
            finally:
                daemon.terminate()
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()


if __name__ == "__main__":
    main()
