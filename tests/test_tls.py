import struct

from pqscan.policy import evaluate
from pqscan.probes import tls as T
from pqscan.model import ScanResult


def _server_hello(version_ext=0x0304, group=0x11EC, hrr=False) -> bytes:
    exts = struct.pack(">HHH", 43, 2, version_ext) + struct.pack(">HHH", 51, 2 if hrr else 4, group)
    if not hrr:
        exts += b"\x00\x00"
    random = T.HRR_RANDOM if hrr else b"\x11" * 32
    return struct.pack(">H", 0x0303) + random + b"\x00" + struct.pack(">H", 0x1301) + b"\x00" + struct.pack(">H", len(exts)) + exts


def test_parse_server_hello_and_hrr():
    r = T.parse_server_hello(_server_hello())
    assert (r.kind, r.version, r.group) == ("server_hello", 0x0304, 0x11EC)
    r = T.parse_server_hello(_server_hello(hrr=True, group=0x0017))
    assert (r.kind, r.group) == ("hello_retry", 0x0017)


def test_client_hello_carries_real_hybrid_share():
    msg = T.build_client_hello("example.com", [T.TLS13], [0x11EC])
    assert msg[0] == 0x16 and msg[5] == 0x01
    # ML-KEM-768 encapsulation key (1184) + X25519 (32)
    assert struct.pack(">HH", 0x11EC, 1216) in msg
    assert b"example.com" in msg


def test_parse_target():
    assert T.parse_target("https://login.example.com/x") == ("login.example.com", 443)
    assert T.parse_target("h:8443") == ("h", 8443)
    assert T.parse_target("[::1]:9443") == ("::1", 9443)


def test_pq_server_detected(tls_server):
    target = tls_server("X25519MLKEM768:X25519")
    r = T.scan_tls(target)
    assert r.versions["TLSv1.3"] is True and r.versions["TLSv1.2"] is False
    assert r.groups["X25519MLKEM768"] is True and r.groups["SecP384r1MLKEM1024"] is False
    assert r.selected_when_mixed == "X25519MLKEM768"
    assert r.certs and r.certs[0].key_alg.name == "EC-secp256r1"
    f = {x.rule_id: x.status for x in evaluate(ScanResult(tls=[r]), "baseline")}
    assert f["PQS-TLS-004"] == "pass" and f["PQS-TLS-006"] == "pass" and f["PQS-TLS-003"] == "pass"
    f = {x.rule_id: x.status for x in evaluate(ScanResult(tls=[r]), "cnsa2")}
    assert f["PQS-TLS-005"] == "fail"  # hybrid ML-KEM-768 is not CNSA 2.0


def test_cnsa2_group_detected(tls_server):
    r = T.scan_tls(tls_server("SecP384r1MLKEM1024:X25519MLKEM768"))
    assert r.groups["SecP384r1MLKEM1024"] is True
    f = {x.rule_id: x.status for x in evaluate(ScanResult(tls=[r]), "cnsa2")}
    assert f["PQS-TLS-005"] == "pass"


def test_classical_server_fails(tls_server):
    r = T.scan_tls(tls_server("X25519:P-256", "TLSv1.2"))
    assert r.versions["TLSv1.2"] is True
    assert not any(r.groups[g] for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"))
    f = {x.rule_id: x for x in evaluate(ScanResult(tls=[r]), "baseline")}
    assert f["PQS-TLS-004"].status == "fail" and f["PQS-TLS-004"].severity == "high"
    assert f["PQS-TLS-003"].status == "fail"


def test_unreachable_is_error_not_pass():
    from conftest import free_port
    r = T.scan_tls(f"127.0.0.1:{free_port()}", timeout=1)
    assert r.errors
    f = evaluate(ScanResult(tls=[r]), "baseline")
    assert [x.status for x in f if x.rule_id == "PQS-TLS-001"] == ["error"]
    assert not [x for x in f if x.status == "pass"]


def test_pq_only_server_still_reports_tls13(tls_server):
    r = T.scan_tls(tls_server("X25519MLKEM768"))
    assert r.versions["TLSv1.3"] is True
    assert r.groups["x25519"] is False and r.groups["X25519MLKEM768"] is True
