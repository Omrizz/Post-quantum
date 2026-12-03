import json

import pytest

from conftest import FIXTURES
from pqscan import jose
from pqscan.harness.rp_probe import probe_rp
from pqscan.model import ScanResult
from pqscan.policy import evaluate
from pqscan.probes.oidc import scan_oidc
from pqscan.probes.saml import scan_saml

needs_mldsa = pytest.mark.skipif(not jose.mldsa_available(), reason="no ML-DSA support")


def _status(scan, profile="baseline"):
    return {(f.rule_id, f.target): f for f in evaluate(scan, profile)}


@needs_mldsa
def test_oidc_lab_idp_is_pq_ready(lab_idp):
    o = scan_oidc(lab_idp.issuer)
    assert not o.errors
    assert {a.name for a in o.id_token_algs} >= {"ML-DSA-65", "ML-DSA-87"}
    assert any(k.kty == "AKP" and k.alg.name == "ML-DSA-87" for k in o.jwks)
    st = {k[0]: v.status for k, v in _status(ScanResult(oidc=[o]), "cnsa2").items()}
    assert st["PQS-OIDC-003"] == st["PQS-OIDC-004"] == st["PQS-OIDC-005"] == "pass"


def test_oidc_weak_provider(tmp_path):
    jwks = {"keys": [
        {"kty": "RSA", "kid": "old", "alg": "RS256", "n": jose.b64u((1 << 1023 | 1).to_bytes(128, "big")), "e": "AQAB"},
        {"kty": "oct", "kid": "oops", "k": "c2VjcmV0"},
    ]}
    (tmp_path / "jwks.json").write_text(json.dumps(jwks))
    disc = {"issuer": "https://weak.test", "jwks_uri": str(tmp_path / "jwks.json"),
            "id_token_signing_alg_values_supported": ["RS256", "none"]}
    (tmp_path / "openid-configuration.json").write_text(json.dumps(disc))
    o = scan_oidc(str(tmp_path / "openid-configuration.json"))
    st = {k[0]: v for k, v in _status(ScanResult(oidc=[o])).items()}
    assert st["PQS-OIDC-001"].status == "fail" and st["PQS-OIDC-001"].severity == "critical"
    assert st["PQS-OIDC-002"].status == "fail" and "RSA-1024" in st["PQS-OIDC-002"].detail
    assert st["PQS-OIDC-003"].status == "fail"


def test_oidc_unreachable_is_error():
    o = scan_oidc("http://127.0.0.1:9/nope", timeout=1)
    st = [f for f in evaluate(ScanResult(oidc=[o]), "baseline")]
    assert [f.status for f in st] == ["error"]


def test_saml_legacy_fixture():
    s = scan_saml(str(FIXTURES / "saml-idp-legacy.xml"))
    assert not s.errors and len(s.entities) == 1
    e = s.entities[0]
    assert e.roles == ["IdP"] and e.want_authn_signed is True
    assert e.certs[0].key_alg.name == "RSA-2048"
    st = {k[0]: v.status for k, v in _status(ScanResult(saml=[s])).items()}
    assert st["PQS-SAML-001"] == "fail"       # SHA-1 advertised
    assert st["PQS-SAML-002"] == "fail"       # no PQ signing
    assert st["PQS-SAML-003"] == "pass"       # alg:SigningMethod declared
    assert st["PQS-SAML-004"] == "warn"       # ML-DSA redirect URL > 2 KiB
    assert st["PQS-SAML-005"] == "fail"       # RSA cert valid past 2030


def test_saml_rejects_dtd(tmp_path):
    p = tmp_path / "evil.xml"
    p.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')
    assert "DTD" in scan_saml(str(p)).errors[0]


@needs_mldsa
def test_rp_legacy_vs_pq_ready(lab_idp, demo_rp):
    legacy = probe_rp(demo_rp(["RS256", "ES256"], 4096), lab_idp, "pqscan")
    ready = probe_rp(demo_rp(["RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], 16384), lab_idp, "pqscan")

    assert legacy.outcomes["ML-DSA-44"]["outcome"] == "rejected"     # alg not on allow-list
    assert legacy.outcomes["ML-DSA-65"]["outcome"] == "size-limit"   # 4.6 KB token hits the 4 KiB limit first
    assert ready.outcomes["ML-DSA-87"]["outcome"] == "accepted"
    assert legacy.max_ok_header < 4096 < legacy.min_fail_header <= legacy.max_ok_header + 256
    assert "431" in legacy.fail_mode

    st = _status(ScanResult(rp=[legacy, ready]), "cnsa2")
    assert st[("PQS-RP-001", legacy.target)].status == "fail"
    assert st[("PQS-RP-002", legacy.target)].status == "fail"
    assert st[("PQS-RP-001", ready.target)].status == "pass"
    assert st[("PQS-RP-002", ready.target)].status == "pass"
    assert st[("PQS-RP-003", legacy.target)].status == "pass"


def test_rp_untrusted_issuer_is_inconclusive(lab_idp, demo_rp):
    from pqscan.harness.lab_idp import LabIdP
    other = LabIdP("http://127.0.0.1:1", algs=["RS256"])  # keys the RP doesn't trust
    r = probe_rp(demo_rp(["RS256"], 8192), other, "pqscan")
    assert r.errors and not r.baseline_alg
    assert [f.status for f in evaluate(ScanResult(rp=[r]), "baseline")] == ["error"]
