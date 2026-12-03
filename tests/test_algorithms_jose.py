import pytest

from pqscan import algorithms as A
from pqscan import jose
from pqscan.sizes import SIG_BYTES, jwt_size


@pytest.mark.parametrize("name,status,cnsa2", [
    ("RS256", A.VULNERABLE, False), ("ES384", A.VULNERABLE, False), ("none", A.WEAK, False),
    ("ML-DSA-65", A.PQC, False), ("ML-DSA-87", A.PQC, True), ("ML-DSA-65-ES256", A.HYBRID, False),
    ("HS512", A.SYMMETRIC, True), ("FOO", A.UNKNOWN, False),
])
def test_jose_classification(name, status, cnsa2):
    a = A.jose_alg(name)
    assert a.status == status and a.cnsa2 == cnsa2


def test_tls_groups():
    assert A.tls_group(0x11EC).status == A.HYBRID
    assert A.tls_group(0x0202).cnsa2 and A.tls_group(0x11ED).cnsa2
    assert not A.tls_group(0x11EC).cnsa2  # ML-KEM-768 is not CNSA 2.0
    assert A.tls_group(0x001D).status == A.VULNERABLE
    assert A.tls_group(0xFFFF).status == A.UNKNOWN


def test_xmldsig_and_x509():
    assert A.xmldsig_alg("http://www.w3.org/2000/09/xmldsig#rsa-sha1").status == A.WEAK
    assert A.xmldsig_alg("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256").status == A.VULNERABLE
    assert A.xmldsig_alg("urn:ietf:params:xml:ns:mldsa#ml-dsa-87").cnsa2
    assert A.x509_sig_alg("2.16.840.1.101.3.4.3.19").name == "ML-DSA-87"
    assert A.x509_sig_alg("1.2.840.113549.1.1.5").status == A.WEAK


@pytest.mark.skipif(not jose.mldsa_available(), reason="no ML-DSA in this cryptography build")
@pytest.mark.parametrize("alg", ["RS256", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_jws_roundtrip(alg):
    key = jose.generate_key(alg)
    jwks = {"keys": [jose.public_jwk(alg, key, "k1")]}
    tok = jose.sign(alg, key, "k1", {"sub": "x"})
    assert jose.verify(tok, jwks, [alg]) == {"sub": "x"}
    h, p, s = tok.split(".")
    tampered = f"{h}.{jose.b64u(b'{\"sub\":\"y\"}')}.{s}"
    with pytest.raises(jose.JwtError):
        jose.verify(tampered, jwks, [alg])
    with pytest.raises(jose.JwtError):
        jose.verify(tok, jwks, ["RS512"])  # alg not on allow-list
    if alg.startswith("ML-DSA"):
        assert len(jose.b64u_dec(s)) == SIG_BYTES[alg]


def test_jwt_size_estimate_matches_reality():
    key = jose.generate_key("ML-DSA-87")
    claims = {"pad": "x" * 785}  # ~800 bytes of JSON
    real = len(jose.sign("ML-DSA-87", key, "k" * 43, claims))
    assert abs(real - jwt_size("ML-DSA-87", 800)) < 40
