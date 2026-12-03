"""Algorithm registry: maps identifiers seen in the wild to a quantum-readiness status.

Identifiers come from several namespaces:
  * TLS NamedGroup code points (IANA "TLS Supported Groups")
  * JOSE "alg" values (RFC 7518, RFC 9964 for ML-DSA)
  * XML Signature / Encryption algorithm URIs (SAML metadata)
  * X.509 signature-algorithm OIDs
  * public-key types decoded by pyca/cryptography
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

# --- readiness status -------------------------------------------------------
PQC = "pqc"                    # post-quantum algorithm (ML-KEM, ML-DSA, LMS, SLH-DSA, ...)
HYBRID = "hybrid"              # classical + PQ combined (e.g. X25519MLKEM768)
VULNERABLE = "quantum-vulnerable"  # classical public-key crypto broken by a CRQC (RSA, ECC, DH)
WEAK = "classically-weak"      # already unacceptable today (SHA-1, RSA<2048, alg=none, ...)
SYMMETRIC = "symmetric"        # symmetric / hash; Grover only halves strength
UNKNOWN = "unknown"

STATUS_ORDER = [WEAK, VULNERABLE, UNKNOWN, SYMMETRIC, HYBRID, PQC]


@dataclass(frozen=True)
class Alg:
    name: str
    family: str
    primitive: str          # signature | kem | key-agreement | hash | mac | none
    status: str
    cnsa2: bool = False     # in the CNSA 2.0 algorithm suite
    nist_level: int | None = None  # NIST PQ security category (0 = broken by CRQC)
    parameter: str | None = None
    oid: str | None = None
    note: str = ""

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v not in (None, "")}


def _a(name, family, primitive, status, **kw) -> Alg:
    if "nist_level" not in kw and status in (VULNERABLE, WEAK):
        kw["nist_level"] = 0
    return Alg(name, family, primitive, status, **kw)


def unknown(name: str, primitive: str = "unknown") -> Alg:
    return Alg(name, "unknown", primitive, UNKNOWN, note="not in pqscan registry")


# --- TLS named groups (key establishment) ------------------------------------
TLS_GROUPS: dict[int, Alg] = {
    0x0017: _a("secp256r1", "ECDH", "key-agreement", VULNERABLE, parameter="P-256"),
    0x0018: _a("secp384r1", "ECDH", "key-agreement", VULNERABLE, parameter="P-384"),
    0x0019: _a("secp521r1", "ECDH", "key-agreement", VULNERABLE, parameter="P-521"),
    0x001D: _a("x25519", "ECDH", "key-agreement", VULNERABLE, parameter="X25519"),
    0x001E: _a("x448", "ECDH", "key-agreement", VULNERABLE, parameter="X448"),
    0x0100: _a("ffdhe2048", "FFDH", "key-agreement", VULNERABLE, parameter="2048"),
    0x0101: _a("ffdhe3072", "FFDH", "key-agreement", VULNERABLE, parameter="3072"),
    0x0200: _a("MLKEM512", "ML-KEM", "kem", PQC, nist_level=1, parameter="512"),
    0x0201: _a("MLKEM768", "ML-KEM", "kem", PQC, nist_level=3, parameter="768"),
    0x0202: _a("MLKEM1024", "ML-KEM", "kem", PQC, cnsa2=True, nist_level=5, parameter="1024"),
    0x11EB: _a("SecP256r1MLKEM768", "ECDH+ML-KEM", "kem", HYBRID, nist_level=3, parameter="768"),
    0x11EC: _a("X25519MLKEM768", "ECDH+ML-KEM", "kem", HYBRID, nist_level=3, parameter="768"),
    0x11ED: _a("SecP384r1MLKEM1024", "ECDH+ML-KEM", "kem", HYBRID, cnsa2=True, nist_level=5,
               parameter="1024", note="ML-KEM-1024 component satisfies CNSA 2.0 key establishment"),
    0x6399: _a("X25519Kyber768Draft00", "ECDH+Kyber", "kem", HYBRID, nist_level=3,
               note="pre-standard draft code point; being removed by browsers/servers"),
}
TLS_GROUP_BY_NAME = {a.name.lower(): cp for cp, a in TLS_GROUPS.items()}


def tls_group(cp: int) -> Alg:
    return TLS_GROUPS.get(cp) or unknown(f"group-0x{cp:04x}", "key-agreement")


# --- JOSE (JWS) algorithms ---------------------------------------------------
_JOSE: dict[str, Alg] = {
    "none": _a("none", "none", "signature", WEAK, note="unsigned tokens"),
    "HS256": _a("HS256", "HMAC", "mac", SYMMETRIC, parameter="SHA-256"),
    "HS384": _a("HS384", "HMAC", "mac", SYMMETRIC, parameter="SHA-384", cnsa2=True),
    "HS512": _a("HS512", "HMAC", "mac", SYMMETRIC, parameter="SHA-512", cnsa2=True),
    "EdDSA": _a("EdDSA", "EdDSA", "signature", VULNERABLE),
    "Ed25519": _a("Ed25519", "EdDSA", "signature", VULNERABLE, parameter="Ed25519"),
    "Ed448": _a("Ed448", "EdDSA", "signature", VULNERABLE, parameter="Ed448"),
    "ES256K": _a("ES256K", "ECDSA", "signature", VULNERABLE, parameter="secp256k1"),
    "ML-DSA-44": _a("ML-DSA-44", "ML-DSA", "signature", PQC, nist_level=2, parameter="44",
                    oid="2.16.840.1.101.3.4.3.17"),
    "ML-DSA-65": _a("ML-DSA-65", "ML-DSA", "signature", PQC, nist_level=3, parameter="65",
                    oid="2.16.840.1.101.3.4.3.18"),
    "ML-DSA-87": _a("ML-DSA-87", "ML-DSA", "signature", PQC, cnsa2=True, nist_level=5,
                    parameter="87", oid="2.16.840.1.101.3.4.3.19"),
}
for _h in ("256", "384", "512"):
    _JOSE[f"RS{_h}"] = _a(f"RS{_h}", "RSA", "signature", VULNERABLE, parameter=f"PKCS1v1.5/SHA-{_h}")
    _JOSE[f"PS{_h}"] = _a(f"PS{_h}", "RSA", "signature", VULNERABLE, parameter=f"PSS/SHA-{_h}")
    _crv = {"256": "P-256", "384": "P-384", "512": "P-521"}[_h]
    _JOSE[f"ES{_h}"] = _a(f"ES{_h}", "ECDSA", "signature", VULNERABLE, parameter=_crv)

_COMPOSITE_JOSE = re.compile(r"^ML-DSA-(44|65|87)-[A-Za-z0-9-]+$")


def jose_alg(name: str) -> Alg:
    if name in _JOSE:
        return _JOSE[name]
    if _COMPOSITE_JOSE.match(name):
        return Alg(name, "ML-DSA+classical", "signature", HYBRID,
                   parameter=name.split("-")[2], note="composite signature (IETF draft)")
    return unknown(name, "signature")


# --- XML Signature algorithm URIs (SAML) -------------------------------------
_XMLDSIG: dict[str, Alg] = {
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1": _a("RSA-SHA1", "RSA", "signature", WEAK),
    "http://www.w3.org/2000/09/xmldsig#dsa-sha1": _a("DSA-SHA1", "DSA", "signature", WEAK),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1": _a("ECDSA-SHA1", "ECDSA", "signature", WEAK),
    "http://www.w3.org/2000/09/xmldsig#sha1": _a("SHA-1", "SHA", "hash", WEAK),
    "http://www.w3.org/2001/04/xmlenc#sha256": _a("SHA-256", "SHA-2", "hash", SYMMETRIC),
    "http://www.w3.org/2001/04/xmldsig-more#sha384": _a("SHA-384", "SHA-2", "hash", SYMMETRIC, cnsa2=True),
    "http://www.w3.org/2001/04/xmlenc#sha512": _a("SHA-512", "SHA-2", "hash", SYMMETRIC, cnsa2=True),
    "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519": _a("Ed25519", "EdDSA", "signature", VULNERABLE),
    "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448": _a("Ed448", "EdDSA", "signature", VULNERABLE),
}
for _h in ("256", "384", "512"):
    _XMLDSIG[f"http://www.w3.org/2001/04/xmldsig-more#rsa-sha{_h}"] = _a(
        f"RSA-SHA{_h}", "RSA", "signature", VULNERABLE)
    _XMLDSIG[f"http://www.w3.org/2007/05/xmldsig-more#sha{_h}-rsa-MGF1"] = _a(
        f"RSA-PSS-SHA{_h}", "RSA", "signature", VULNERABLE)
    _XMLDSIG[f"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha{_h}"] = _a(
        f"ECDSA-SHA{_h}", "ECDSA", "signature", VULNERABLE)

_MLDSA_URI = re.compile(r"ml-?dsa-?(44|65|87)", re.I)


def xmldsig_alg(uri: str) -> Alg:
    if uri in _XMLDSIG:
        return _XMLDSIG[uri]
    m = _MLDSA_URI.search(uri)
    if m:
        base = _JOSE[f"ML-DSA-{m.group(1)}"]
        return Alg(base.name, base.family, base.primitive, PQC, cnsa2=base.cnsa2,
                   nist_level=base.nist_level, parameter=base.parameter, oid=base.oid,
                   note="ML-DSA XML Signature URI is only defined in an individual Internet-Draft")
    return unknown(uri, "signature")


# --- X.509 signature algorithm OIDs ------------------------------------------
_X509_SIG: dict[str, Alg] = {
    "1.2.840.113549.1.1.4": _a("md5WithRSAEncryption", "RSA", "signature", WEAK),
    "1.2.840.113549.1.1.5": _a("sha1WithRSAEncryption", "RSA", "signature", WEAK),
    "1.2.840.113549.1.1.11": _a("sha256WithRSAEncryption", "RSA", "signature", VULNERABLE),
    "1.2.840.113549.1.1.12": _a("sha384WithRSAEncryption", "RSA", "signature", VULNERABLE),
    "1.2.840.113549.1.1.13": _a("sha512WithRSAEncryption", "RSA", "signature", VULNERABLE),
    "1.2.840.113549.1.1.10": _a("RSASSA-PSS", "RSA", "signature", VULNERABLE),
    "1.2.840.10045.4.1": _a("ecdsa-with-SHA1", "ECDSA", "signature", WEAK),
    "1.2.840.10045.4.3.2": _a("ecdsa-with-SHA256", "ECDSA", "signature", VULNERABLE),
    "1.2.840.10045.4.3.3": _a("ecdsa-with-SHA384", "ECDSA", "signature", VULNERABLE),
    "1.2.840.10045.4.3.4": _a("ecdsa-with-SHA512", "ECDSA", "signature", VULNERABLE),
    "1.3.101.112": _a("Ed25519", "EdDSA", "signature", VULNERABLE),
    "1.3.101.113": _a("Ed448", "EdDSA", "signature", VULNERABLE),
    "2.16.840.1.101.3.4.3.17": _JOSE["ML-DSA-44"],
    "2.16.840.1.101.3.4.3.18": _JOSE["ML-DSA-65"],
    "2.16.840.1.101.3.4.3.19": _JOSE["ML-DSA-87"],
    "1.2.840.113549.1.9.16.3.17": _a("HSS-LMS", "LMS", "signature", PQC, cnsa2=True, nist_level=5,
                                     note="stateful hash-based; CNSA 2.0 for software/firmware signing"),
}
for _i in range(20, 32):  # SLH-DSA (FIPS 205) parameter sets
    _X509_SIG[f"2.16.840.1.101.3.4.3.{_i}"] = _a(
        f"SLH-DSA-{_i}", "SLH-DSA", "signature", PQC,
        note="FIPS 205; NSA does not plan to add SLH-DSA to CNSA 2.0")


def x509_sig_alg(oid: str) -> Alg:
    if oid in _X509_SIG:
        return _X509_SIG[oid]
    if oid.startswith("1.3.6.1.5.5.7.6."):
        return Alg(f"composite-{oid}", "ML-DSA+classical", "signature", HYBRID,
                   oid=oid, note="composite ML-DSA signature (LAMPS draft)")
    return unknown(oid, "signature")


# --- public keys --------------------------------------------------------------
def public_key_alg(key) -> Alg:
    """Classify a pyca/cryptography public key object."""
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    if isinstance(key, rsa.RSAPublicKey):
        bits = key.key_size
        status = WEAK if bits < 2048 else VULNERABLE
        return _a(f"RSA-{bits}", "RSA", "signature", status, parameter=str(bits))
    if isinstance(key, ec.EllipticCurvePublicKey):
        name = key.curve.name
        status = WEAK if key.curve.key_size < 224 else VULNERABLE
        return _a(f"EC-{name}", "EC", "signature", status, parameter=name)
    if isinstance(key, ed25519.Ed25519PublicKey):
        return _JOSE["Ed25519"]
    if isinstance(key, ed448.Ed448PublicKey):
        return _JOSE["Ed448"]
    if isinstance(key, dsa.DSAPublicKey):
        return _a(f"DSA-{key.key_size}", "DSA", "signature", WEAK)
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        for p in ("44", "65", "87"):
            if isinstance(key, getattr(mldsa, f"MLDSA{p}PublicKey")):
                return _JOSE[f"ML-DSA-{p}"]
    except ImportError:  # older cryptography without ML-DSA
        pass
    return unknown(type(key).__name__, "signature")


def worst(algs) -> str:
    """Return the least-ready status among algs."""
    statuses = [a.status for a in algs] or [UNKNOWN]
    return min(statuses, key=STATUS_ORDER.index)


def is_pq(alg: Alg) -> bool:
    return alg.status in (PQC, HYBRID)
