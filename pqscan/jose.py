"""Minimal JWS (compact) sign/verify for the test harness.

Supports RS256, ES256 and ML-DSA-44/65/87 (RFC 9964: pure ML-DSA, empty context,
JWK kty "AKP" with the raw public key in "pub"). All primitives come from
pyca/cryptography; this module only does the JOSE encoding.
"""

from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover - cryptography < 47
    mldsa = None

MLDSA_ALGS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mldsa_available() -> bool:
    return mldsa is not None


def generate_key(alg: str):
    if alg == "RS256":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if alg == "ES256":
        return ec.generate_private_key(ec.SECP256R1())
    if alg in MLDSA_ALGS:
        if mldsa is None:
            raise RuntimeError("this cryptography build has no ML-DSA support")
        return getattr(mldsa, f"MLDSA{alg[-2:]}PrivateKey").generate()
    raise ValueError(f"unsupported alg {alg}")


def public_jwk(alg: str, key, kid: str) -> dict:
    pub = key.public_key()
    if alg == "RS256":
        n = pub.public_numbers()
        return {"kty": "RSA", "kid": kid, "use": "sig", "alg": alg,
                "n": b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")),
                "e": b64u(n.e.to_bytes((n.e.bit_length() + 7) // 8, "big"))}
    if alg == "ES256":
        n = pub.public_numbers()
        return {"kty": "EC", "kid": kid, "use": "sig", "alg": alg, "crv": "P-256",
                "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
    return {"kty": "AKP", "kid": kid, "use": "sig", "alg": alg, "pub": b64u(pub.public_bytes_raw())}


def sign(alg: str, key, kid: str, claims: dict) -> str:
    header = {"alg": alg, "kid": kid, "typ": "JWT"}
    signing_input = (b64u(json.dumps(header, separators=(",", ":")).encode()) + "."
                     + b64u(json.dumps(claims, separators=(",", ":")).encode())).encode()
    if alg == "RS256":
        sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = key.sign(signing_input)
    return signing_input.decode() + "." + b64u(sig)


def _public_from_jwk(jwk: dict):
    kty = jwk["kty"]
    if kty == "RSA":
        return rsa.RSAPublicNumbers(int.from_bytes(b64u_dec(jwk["e"]), "big"),
                                    int.from_bytes(b64u_dec(jwk["n"]), "big")).public_key()
    if kty == "EC":
        return ec.EllipticCurvePublicNumbers(int.from_bytes(b64u_dec(jwk["x"]), "big"),
                                             int.from_bytes(b64u_dec(jwk["y"]), "big"),
                                             ec.SECP256R1()).public_key()
    if kty == "AKP" and mldsa is not None:
        return getattr(mldsa, f"MLDSA{jwk['alg'][-2:]}PublicKey").from_public_bytes(b64u_dec(jwk["pub"]))
    raise ValueError(f"unsupported JWK kty={kty}")


class JwtError(Exception):
    pass


def verify(token: str, jwks: dict, allowed_algs: list[str]) -> dict:
    """Verify a compact JWS against a JWKS; returns claims or raises JwtError."""
    try:
        h64, p64, s64 = token.split(".")
        header = json.loads(b64u_dec(h64))
        claims = json.loads(b64u_dec(p64))
        sig = b64u_dec(s64)
    except Exception as e:  # noqa: BLE001
        raise JwtError(f"malformed token: {e}") from e
    alg = header.get("alg")
    if alg not in allowed_algs:
        raise JwtError(f"alg {alg} not allowed")
    jwk = next((k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")), None)
    if jwk is None or jwk.get("alg", alg) != alg:
        raise JwtError("no matching key")
    pub = _public_from_jwk(jwk)
    data = f"{h64}.{p64}".encode()
    try:
        if alg == "RS256":
            pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "ES256":
            pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                       data, ec.ECDSA(hashes.SHA256()))
        else:
            pub.verify(sig, data)
    except Exception as e:  # noqa: BLE001
        raise JwtError("bad signature") from e
    return claims
