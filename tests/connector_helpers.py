import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from app.connectors.base import Response
from app.connectors.contract import load_fixture
from app.connectors.runtime import FixtureTransport


class Clock:
    """Deterministic time: sleeping advances the clock and is recorded; nothing ever really waits."""

    def __init__(self):
        self.t, self.sleeps = 0.0, []

    def now(self):
        return self.t

    def sleep(self, d):
        self.sleeps.append(d)
        self.t += d


class FixedRng:
    def random(self):
        return 0.0


def resp(status=200, headers=None, body=b""):
    return Response(status, {k.lower(): v for k, v in (headers or {}).items()}, body if isinstance(body, bytes) else json.dumps(body).encode())


class ScriptedTransport:
    """Returns scripted responses first (one per call), then replays the adapter's SYNTHETIC fixtures."""

    def __init__(self, adapter, script=None):
        self.script, self.inner, self.calls = list(script or []), FixtureTransport(adapter, load_fixture(adapter)["pages"]), 0

    def send(self, req):
        self.calls += 1
        if self.script:
            r = self.script.pop(0)
            if isinstance(r, Exception):
                raise r
            return r
        return self.inner.send(req)


class OktaServer:
    """A local test double that speaks the Okta System Log protocol (SSWS auth, Link-header pagination, 429s).
    It exists to exercise the real HTTP transport path; it is not Okta and proves nothing about a real tenant."""

    def __init__(self, pages, token="test-token"):
        self.pages, self.token, self.requests, self.script = [*pages, []], token, [], []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                u = urlparse(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                outer.requests.append({"path": u.path, "params": q, "auth": self.headers.get("Authorization")})
                if u.path == "/redirect-me":
                    self.send_response(302)
                    self.send_header("Location", "http://evil.invalid/steal")
                    self.end_headers()
                    return
                if outer.script:
                    status, headers, body = outer.script.pop(0)
                    self.send_response(status)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())
                    return
                if self.headers.get("Authorization") != f"SSWS {outer.token}":
                    self.send_response(401)  # deliberately echoes the credential header, as a careless server might
                    self.end_headers()
                    self.wfile.write(json.dumps({"errorSummary": f"Invalid token provided: {self.headers.get('Authorization')}"}).encode())
                    return
                i = int(q.get("after", 0))
                data = outer.pages[i] if i < len(outer.pages) else []
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Link", f'<{outer.url}/api/v1/logs?limit=100>; rel="self"')
                self.send_header("Link", f'<{outer.url}/api/v1/logs?after={i + 1}&limit=100>; rel="next"')
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
