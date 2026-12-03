"""Local dev server: serves dist/ and proxies /pqc/api/* to the triage service (like nginx in production).

    python3 scripts/dev_server.py [port]      # then open http://localhost:<port>/pqc/
"""
import sys
import urllib.error
import urllib.request
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DIST = Path(__file__).resolve().parent.parent / "dist"
API = "http://127.0.0.1:8790"


class H(SimpleHTTPRequestHandler):
    def _proxy(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if self.command == "POST" else None
        req = urllib.request.Request(API + self.path[len("/pqc/api"):], data=body, method=self.command,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                code, data = r.status, r.read()
        except urllib.error.HTTPError as e:
            code, data = e.code, e.read()
        except Exception:
            code, data = 502, b'{"ok": false, "error": "triage service not running"}'
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        return self._proxy() if self.path.startswith("/pqc/api/") else super().do_GET()

    def do_POST(self):
        return self._proxy() if self.path.startswith("/pqc/api/") else self.send_error(405)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8077
    ThreadingHTTPServer(("127.0.0.1", port), partial(H, directory=str(DIST))).serve_forever()
