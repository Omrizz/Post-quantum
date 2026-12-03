"""X.509 certificate parsing/classification via pyca/cryptography."""

from __future__ import annotations

import base64
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ..algorithms import Alg, public_key_alg, unknown, x509_sig_alg
from ..model import CertInfo


def _key_alg(cert: x509.Certificate) -> Alg:
    try:
        return public_key_alg(cert.public_key())
    except Exception:  # unsupported key type for this OpenSSL build
        oid = cert.public_key_algorithm_oid.dotted_string
        return x509_sig_alg(oid) if oid.startswith("2.16.840.1.101.3.4.3.") else unknown(oid)


def cert_info(der: bytes, position: str) -> CertInfo:
    cert = x509.load_der_x509_certificate(der)
    return CertInfo(
        position=position,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        serial=format(cert.serial_number, "x"),
        sha256=hashlib.sha256(der).hexdigest(),
        key_alg=_key_alg(cert),
        sig_alg=x509_sig_alg(cert.signature_algorithm_oid.dotted_string),
        pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


def cert_info_b64(b64: str, position: str) -> CertInfo:
    return cert_info(base64.b64decode("".join(b64.split())), position)


def chain_positions(ders: list[bytes]) -> list[CertInfo]:
    out = []
    for i, der in enumerate(ders):
        pos = "leaf" if i == 0 else "intermediate"
        info = cert_info(der, pos)
        if i > 0 and info.subject == info.issuer:
            info.position = "root"
        out.append(info)
    return out
