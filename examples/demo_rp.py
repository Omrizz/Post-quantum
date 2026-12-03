"""Demo relying party (API) for exercising `pqscan scan --rp`.

Simulates the two things that break during PQ identity migration:
  * a JOSE allow-list that doesn't know ML-DSA      (--accept)
  * a proxy/server header-size limit (nginx: 8 KiB) (--max-header)

  python examples/demo_rp.py --port 9500 --jwks http://127.0.0.1:9400/jwks \
      --accept RS256,ES256 --max-header 8192          # "legacy" RP
  python examples/demo_rp.py --port 9501 --jwks http://127.0.0.1:9400/jwks \
      --accept RS256,ES256,ML-DSA-44,ML-DSA-65,ML-DSA-87 --max-header 16384   # "PQ-ready" RP
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from pqscan import jose  # noqa: E402

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def make_handler(jwks_url: str, accept: list[str], max_header: int, audience: str):
    cache = {"jwks": None, "at": 0.0}

    def jwks():
        if cache["jwks"] is None or time.time() - cache["at"] > 60:
            with _NO_PROXY.open(jwks_url, timeout=5) as r:
                cache["jwks"], cache["at"] = json.load(r), time.time()
        return cache["jwks"]

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, code: int, body: dict):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            auth = self.headers.get("Authorization", "")
            if len("Authorization: ") + len(auth) > max_header:
                return self._reply(431, {"error": "request header too large"})
            if not auth.startswith("Bearer "):
                return self._reply(401, {"error": "missing bearer token"})
            try:
                claims = jose.verify(auth[7:], jwks(), accept)
            except jose.JwtError as e:
                return self._reply(401, {"error": str(e)})
            if claims.get("aud") != audience or claims.get("exp", 0) < time.time():
                return self._reply(401, {"error": "bad aud/exp"})
            return self._reply(200, {"sub": claims.get("sub")})

        def log_message(self, *a):
            pass

    return Handler


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=9500)
    p.add_argument("--jwks", default="http://127.0.0.1:9400/jwks")
    p.add_argument("--accept", default="RS256,ES256")
    p.add_argument("--max-header", type=int, default=8192)
    p.add_argument("--audience", default="pqscan")
    a = p.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port),
                              make_handler(a.jwks, a.accept.split(","), a.max_header, a.audience))
    print(f"demo RP on http://127.0.0.1:{a.port}/ accept={a.accept} max_header={a.max_header}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
