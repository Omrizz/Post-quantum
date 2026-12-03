"""Tiny HTTP(S)/file fetcher (stdlib only; honours HTTPS_PROXY and SSL_CERT_FILE)."""

from __future__ import annotations

import json
import os
import urllib.request

UA = "pqscan/0.1 (+post-quantum readiness scanner)"
MAX_BYTES = 5 * 1024 * 1024


def fetch_bytes(url: str, timeout: float = 15.0) -> bytes:
    if os.path.exists(url):
        with open(url, "rb") as f:
            return f.read(MAX_BYTES)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - user-supplied scan target
        return r.read(MAX_BYTES)


def fetch_json(url: str, timeout: float = 15.0) -> dict:
    return json.loads(fetch_bytes(url, timeout))
