"""A read-only page for this computer. Everything an attacker typed is shown as text, never as HTML."""
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .analyse import study_all, summary
from .store import Store

PAGE = Path(__file__).with_name("dashboard.html")
LATEST = 500


def run(data, port, ready=None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Host", "").rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):  # another website must not read this page through a changed DNS entry
                return self._send(403, "text/plain", b"forbidden")
            if self.path == "/":
                return self._send(200, "text/html; charset=utf-8", PAGE.read_bytes())
            if self.path != "/api":
                return self._send(404, "text/plain", b"not found")
            store = Store(data, read_only=True)
            try:
                studied = study_all(store.sessions())  # shortcut: reads everything each time, page through it when there are many thousand visits
            except sqlite3.Error as e:
                return self._send(503, "text/plain", str(e).encode())
            finally:
                store.db.close()
            self._send(200, "application/json", json.dumps({"summary": summary(studied), "visits": studied[-LATEST:][::-1]}).encode())

        def _send(self, code, kind, body):
            self.send_response(code)
            for name, value in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                                ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")):
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if ready:
        return server
    print(f"http://127.0.0.1:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
