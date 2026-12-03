"""OIDC discovery + JWKS probe."""

from __future__ import annotations

import base64

from ..algorithms import WEAK, Alg, jose_alg, unknown
from ..model import JwkInfo, OidcResult
from ..sizes import jwt_size_table
from .fetch import fetch_json
from .x509util import cert_info_b64

ALG_FIELDS = [
    "userinfo_signing_alg_values_supported",
    "request_object_signing_alg_values_supported",
    "token_endpoint_auth_signing_alg_values_supported",
    "introspection_signing_alg_values_supported",
    "authorization_signing_alg_values_supported",
    "dpop_signing_alg_values_supported",
]


def discovery_url(target: str) -> str:
    if ".well-known" in target or target.endswith(".json"):
        return target
    return target.rstrip("/") + "/.well-known/openid-configuration"


def _b64u_int(s: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), "big")


def classify_jwk(jwk: dict) -> JwkInfo:
    kty = jwk.get("kty", "?")
    alg_name = jwk.get("alg")
    desc = kty
    if kty == "RSA" and "n" in jwk:
        bits = _b64u_int(jwk["n"]).bit_length()
        desc = f"RSA-{bits}"
        alg = jose_alg(alg_name or "RS256")
        if bits < 2048:
            alg = Alg(f"RSA-{bits}", "RSA", "signature", WEAK, nist_level=0, parameter=str(bits),
                      note="RSA modulus below 2048 bits")
    elif kty == "EC":
        desc = f"EC-{jwk.get('crv')}"
        alg = jose_alg(alg_name or {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}.get(
            jwk.get("crv"), "ES256"))
    elif kty == "OKP":
        desc = f"OKP-{jwk.get('crv')}"
        alg = jose_alg(alg_name or jwk.get("crv", "EdDSA"))
    elif kty == "AKP":  # RFC 9964 algorithm key pair (ML-DSA)
        desc = f"AKP-{alg_name}"
        alg = jose_alg(alg_name) if alg_name else unknown("AKP")
    elif kty == "oct":
        alg = jose_alg(alg_name or "HS256")
        desc = "symmetric (published in JWKS!)"
    else:
        alg = jose_alg(alg_name) if alg_name else unknown(kty)
    certs = []
    for i, c in enumerate(jwk.get("x5c", [])[:3]):
        try:
            certs.append(cert_info_b64(c, "leaf" if i == 0 else "intermediate"))
        except Exception:  # noqa: BLE001
            pass
    return JwkInfo(kid=jwk.get("kid"), kty=kty, use=jwk.get("use"), alg=alg, key_desc=desc, certs=certs)


def scan_oidc(target: str, payload_bytes: int = 800, timeout: float = 15.0) -> OidcResult:
    url = discovery_url(target)
    res = OidcResult(target=target, discovery_url=url)
    try:
        disc = fetch_json(url, timeout)
    except Exception as e:  # noqa: BLE001
        res.errors.append(f"discovery: {type(e).__name__}: {e}")
        return res
    res.raw["discovery"] = disc
    res.issuer = disc.get("issuer", "")
    res.id_token_algs = [jose_alg(a) for a in disc.get("id_token_signing_alg_values_supported", [])]
    for f in ALG_FIELDS:
        if f in disc:
            res.other_algs[f] = [jose_alg(a) for a in disc[f]]
    jwks_uri = disc.get("jwks_uri")
    if jwks_uri:
        try:
            jwks = fetch_json(jwks_uri, timeout)
            res.raw["jwks"] = jwks
            res.jwks = [classify_jwk(k) for k in jwks.get("keys", [])]
        except Exception as e:  # noqa: BLE001
            res.errors.append(f"jwks: {type(e).__name__}: {e}")
    else:
        res.errors.append("discovery document has no jwks_uri")
    res.token_sizes = jwt_size_table(payload_bytes=payload_bytes)
    return res

