"""Lab identity provider: mints RS256 / ES256 / ML-DSA-signed JWTs and serves OIDC discovery + JWKS.

Point a *staging* relying party at this issuer (or at the exported jwks.json)
and use the RP probe to see whether it accepts PQ-signed tokens.
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from .. import jose

DEFAULT_ALGS = ["RS256", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


class LabIdP:
    def __init__(self, issuer: str, algs=None, keys_dir: str | None = None):
        self.issuer = issuer.rstrip("/")
        self.algs = [a for a in (algs or DEFAULT_ALGS)
                     if a not in jose.MLDSA_ALGS or jose.mldsa_available()]
        self.keys = {}
        kd = Path(keys_dir) if keys_dir else None
        for alg in self.algs:
            path = kd / f"{alg}.pem" if kd else None
            if path and path.exists():
                self.keys[alg] = serialization.load_pem_private_key(path.read_bytes(), None)
            else:
                self.keys[alg] = jose.generate_key(alg)
                if path:
                    kd.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(self.keys[alg].private_bytes(
                        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption()))
                    os.chmod(path, 0o600)

    @staticmethod
    def kid(alg: str) -> str:
        return "pqscan-" + alg.lower()

    def jwks(self) -> dict:
        return {"keys": [jose.public_jwk(a, self.keys[a], self.kid(a)) for a in self.algs]}

    def discovery(self) -> dict:
        return {"issuer": self.issuer, "jwks_uri": f"{self.issuer}/jwks",
                "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token",
                "response_types_supported": ["id_token"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": self.algs}

    def mint(self, alg: str, audience: str, pad: int = 0, ttl: int = 300, extra: dict | None = None) -> str:
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": audience, "sub": "pqscan-probe", "iat": now, "exp": now + ttl}
        claims.update(extra or {})
        if pad:
            claims["pqscan_pad"] = "x" * pad
        return jose.sign(alg, self.keys[alg], self.kid(alg), claims)

    # --- HTTP server ---------------------------------------------------------
    def serve(self, host: str = "127.0.0.1", port: int = 9400) -> ThreadingHTTPServer:
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                path = self.path.split("?")[0].rstrip("/")
                if path.endswith("/.well-known/openid-configuration"):
                    body = idp.discovery()
                elif path.endswith("/jwks"):
                    body = idp.jwks()
                else:
                    self.send_error(404)
                    return
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer((host, port), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
