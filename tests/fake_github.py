"""A local stand-in for GitHub that replays recorded fixtures.

Serves both endpoints the auditor uses, from tests/fixtures/<org>/:

  GET /orgs/<org>/members?per_page=100[&page=N]  -> members-pageN.json, with a
                                                    Link: rel="next" header like GitHub's
  GET /<user>.keys                               -> keys/<user>.keys (404 if absent)

Simulated failure modes:
  * an org with no fixture directory -> 404 from the members endpoint
  * users listed in FLAKY_USERS      -> 429 (Retry-After: 0) on their first request

Run standalone to poke at it by hand:

  python3 tests/fake_github.py            # prints the base URL, Ctrl-C to stop
  ./ssh_key_auditor.py acme --api-url http://127.0.0.1:PORT --keys-url http://127.0.0.1:PORT
"""

import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
FLAKY_USERS = {"mallory"}


class _Server(ThreadingHTTPServer):
    # The default listen backlog (5) is smaller than the auditor's worker pool;
    # on macOS overflowing it resets connections.
    request_queue_size = 128
    daemon_threads = True


class FakeGitHub:
    def __init__(self, fixtures=FIXTURES, flaky_users=FLAKY_USERS):
        self.fixtures = fixtures
        self.flaky_users = set(flaky_users)
        self.requests = []  # (path, headers dict) for assertions
        self._lock = threading.Lock()
        self._seen_flaky = set()
        self._server = _Server(("127.0.0.1", 0), self._handler())
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)

    @property
    def url(self):
        host, port = self._server.server_address[:2]
        return "http://{}:{}".format(host, port)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def requests_to(self, pattern):
        return [(p, h) for p, h in self.requests if re.search(pattern, p)]

    # ------------------------------------------------------------------ #

    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass  # keep test output quiet

            def do_GET(self):
                with fake._lock:
                    fake.requests.append((self.path, dict(self.headers)))
                parsed = urlparse(self.path)

                m = re.fullmatch(r"/orgs/([^/]+)/members", parsed.path)
                if m:
                    return self._members(m.group(1), parse_qs(parsed.query))

                m = re.fullmatch(r"/([^/]+)\.keys", parsed.path)
                if m:
                    return self._keys(m.group(1))

                self._send(404, "Not Found\n")

            def _members(self, org, query):
                page = int(query.get("page", ["1"])[0])
                path = os.path.join(fake.fixtures, org, "members-page{}.json".format(page))
                if not os.path.exists(path):
                    return self._send(404, '{"message": "Not Found", "status": "404"}',
                                      "application/json; charset=utf-8")
                headers = {}
                next_path = os.path.join(fake.fixtures, org, "members-page{}.json".format(page + 1))
                if os.path.exists(next_path):
                    headers["Link"] = '<{}/orgs/{}/members?per_page=100&page={}>; rel="next"'.format(
                        fake.url, org, page + 1)
                with open(path) as f:
                    self._send(200, f.read(), "application/json; charset=utf-8", headers)

            def _keys(self, user):
                with fake._lock:
                    first_time = user in fake.flaky_users and user not in fake._seen_flaky
                    fake._seen_flaky.add(user)
                if first_time:
                    return self._send(429, "Too Many Requests\n", headers={"Retry-After": "0"})
                for org in sorted(os.listdir(fake.fixtures)):
                    path = os.path.join(fake.fixtures, org, "keys", user + ".keys")
                    if os.path.exists(path):
                        with open(path) as f:
                            return self._send(200, f.read())
                self._send(404, "Not Found\n")

            def _send(self, code, body, content_type="text/plain; charset=utf-8", headers=None):
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

        return Handler


if __name__ == "__main__":
    fake = FakeGitHub().start()
    print("Fake GitHub at {}  (orgs: {})".format(fake.url, ", ".join(os.listdir(fake.fixtures))))
    print("  ./ssh_key_auditor.py acme --api-url {0} --keys-url {0}".format(fake.url))
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        fake.stop()
        sys.exit(0)
