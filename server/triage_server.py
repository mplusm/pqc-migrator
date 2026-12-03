"""Tiny triage proxy for the web scanner's optional AI review.

Holds the inference API key server-side so the browser never sees it. The
browser sends ONE structured finding (rule, algorithm, a code window); this
service builds the prompt itself with a fixed model, so the endpoint can't be
used as a general-purpose LLM. Runs behind nginx (which adds rate limiting).

Env:
  QSCAN_LLM_BASE_URL   e.g. https://inferx.thinkingdbx.com/v1
  QSCAN_LLM_MODEL      e.g. inferx-auto
  QSCAN_LLM_API_KEY    secret
  TRIAGE_BIND          default 127.0.0.1:18790
Endpoints:
  GET  /health   -> {"ok": bool}            (upstream reachability, cached 60s)
  POST /triage   -> {"ok": true, "triage": {...}} | {"ok": false, "error": "..."}
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from qscan.llm import SYSTEM, _parse  # noqa: E402  (same prompt and parser as the CLI)

BASE = os.environ.get("QSCAN_LLM_BASE_URL", "").rstrip("/")
MODEL = os.environ.get("QSCAN_LLM_MODEL", "inferx-auto")
KEY = os.environ.get("QSCAN_LLM_API_KEY", "")
MAX_BODY = 24_000
MAX_CODE = 8_000
FIELDS = ("rule_id", "algorithm", "role", "threat", "file", "line", "replacement", "plan", "library")
PEM_BODY = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----)", re.S)
_health = {"t": 0.0, "ok": False}


def _upstream(path: str, payload: dict | None, timeout: int) -> dict:
    req = urllib.request.Request(BASE + path, method="POST" if payload is not None else "GET",
                                 data=json.dumps(payload).encode() if payload is not None else None,
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {KEY}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def health() -> bool:
    if time.time() - _health["t"] < 60:
        return _health["ok"]
    ok = False
    try:
        _upstream("/models", None, 8)
        ok = True
    except urllib.error.HTTPError as e:
        ok = e.code < 500 and e.code not in (401, 403)  # e.g. 404: no /models route, but the server is up
    except Exception:
        ok = False
    _health.update(t=time.time(), ok=ok)
    return ok


def triage(f: dict) -> dict:
    code = PEM_BODY.sub(r"\1\n[REDACTED]\n\3", str(f.get("code", ""))[:MAX_CODE])
    meta = {k: str(f.get(k, ""))[:300] for k in FIELDS}
    user = (f"File: {meta['file']}  line {meta['line']}\nRule: {meta['rule_id']}\n"
            f"Algorithm: {meta['algorithm']} ({meta['role']}, threat: {meta['threat']})\n"
            f"Suggested target: {meta['replacement']}\nPlaybook: {meta['plan']}\nLibrary: {meta['library'] or 'n/a'}\n\n"
            f"Code:\n```\n{code}\n```")
    payload = {"model": MODEL, "temperature": 0, "max_tokens": 1500,
               "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]}
    data = _upstream("/chat/completions", payload, 90)
    text = (data.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    obj = _parse(text)
    if not obj:
        raise ValueError("model returned an unreadable answer")
    return {k: obj.get(k, "") for k in ("verdict", "data_lifetime", "rationale", "migration_plan", "patch")}


class H(BaseHTTPRequestHandler):
    server_version = "pqc-triage"

    def _send(self, code: int, obj: dict):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/health"):
            return self._send(200, {"ok": bool(BASE and KEY) and health()})
        self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/triage"):
            return self._send(404, {"ok": False, "error": "not found"})
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self._send(413, {"ok": False, "error": "request too large"})
        try:
            f = json.loads(self.rfile.read(n))
            if not isinstance(f, dict) or not f.get("rule_id"):
                raise ValueError
        except Exception:
            return self._send(400, {"ok": False, "error": "bad request"})
        try:
            return self._send(200, {"ok": True, "triage": triage(f)})
        except urllib.error.HTTPError as e:
            _health.update(t=time.time(), ok=False)
            return self._send(502, {"ok": False, "error": f"AI service error ({e.code})"})
        except (urllib.error.URLError, TimeoutError):
            _health.update(t=time.time(), ok=False)
            return self._send(503, {"ok": False, "error": "AI service unavailable"})
        except ValueError as e:
            return self._send(502, {"ok": False, "error": str(e)})

    def log_message(self, fmt, *args):  # no request bodies or code in logs
        sys.stderr.write("%s %s\n" % (self.command, self.path))


def main():
    host, port = os.environ.get("TRIAGE_BIND", "127.0.0.1:18790").rsplit(":", 1)
    if not (BASE and KEY):
        print("warning: QSCAN_LLM_BASE_URL / QSCAN_LLM_API_KEY not set; /health will report ok=false", file=sys.stderr)
    ThreadingHTTPServer((host, int(port)), H).serve_forever()


if __name__ == "__main__":
    main()
