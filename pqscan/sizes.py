"""Size arithmetic for PQ signatures in identity artefacts.

Signature sizes: FIPS 204 Table 2 (ML-DSA), RFC 7518 (RSA/ECDSA), RFC 8032 (EdDSA).
"""

from __future__ import annotations

import json
import math

SIG_BYTES = {
    "RS256": 256, "PS256": 256,     # RSA-2048
    "ES256": 64, "ES384": 96, "EdDSA": 64,
    "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627,
}
PUBKEY_BYTES = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}

# Common default limits. These are defaults, not guarantees: deployments override them.
LIMITS = {
    "browser cookie (per cookie, RFC 6265 practical minimum)": 4096,
    "nginx large_client_header_buffers (per header line)": 8192,
    "Apache LimitRequestFieldSize (per header field)": 8190,
    "Node.js --max-http-header-size (all headers)": 16384,
}
URL_LIMITS = {
    "conservative URL length (legacy browsers/proxies)": 2048,
    "typical server request-line limit (nginx/Apache 8 KiB)": 8192,
}


def b64url_len(n: int) -> int:
    return math.ceil(n * 4 / 3)


def jwt_size(alg: str, payload_bytes: int = 800, kid_len: int = 43) -> int:
    header = json.dumps({"alg": alg, "kid": "k" * kid_len, "typ": "JWT"}, separators=(",", ":"))
    return b64url_len(len(header)) + 1 + b64url_len(payload_bytes) + 1 + b64url_len(SIG_BYTES[alg])


def jwt_size_table(algs=("RS256", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
                   payload_bytes: int = 800) -> dict[str, dict[str, int]]:
    out = {}
    for a in algs:
        tok = jwt_size(a, payload_bytes)
        out[a] = {
            "jwt": tok,
            "authorization_header": len("Authorization: Bearer ") + tok,
            "cookie_with_id_token": len("id_token=") + tok,
        }
    return out


def urlencoded_b64_len(n_bytes: int) -> int:
    """Standard base64 then percent-encoded: '+', '/' and '=' become 3 chars each."""
    b64 = 4 * math.ceil(n_bytes / 3)
    return round(b64 * (1 + 2 * 2 / 64)) + 4  # ~2/64 of chars are + or /, plus padding


def saml_redirect_len(location: str, sig_alg: str, sig_alg_uri_len: int = 60,
                      deflated_request: int = 420, relay_state: int = 80) -> int:
    """Estimate HTTP-Redirect binding URL length for a signed AuthnRequest (SAML bindings §3.4.4.1)."""
    return (len(location) + len("?SAMLRequest=") + urlencoded_b64_len(deflated_request)
            + len("&RelayState=") + relay_state + len("&SigAlg=") + int(sig_alg_uri_len * 1.3)
            + len("&Signature=") + urlencoded_b64_len(SIG_BYTES[sig_alg]))
