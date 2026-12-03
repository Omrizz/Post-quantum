import hashlib
import json
import xml.etree.ElementTree as ET

from conftest import FIXTURES
from pqscan.cbom import build_cbom
from pqscan.model import ScanResult
from pqscan.policy import evaluate, gate, load_rules, CHECKS
from pqscan.probes.saml import scan_saml


def test_every_rule_has_check_and_refs():
    for r in load_rules():
        assert r["check"] in CHECKS, r["id"]
        assert r["refs"] and r["remediation"], r["id"]


def test_cbom_is_cyclonedx_16():
    bom = build_cbom(ScanResult(saml=[scan_saml(str(FIXTURES / "saml-idp-legacy.xml"))]))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    types = {c["cryptoProperties"]["assetType"] for c in bom["components"]}
    assert {"algorithm", "certificate", "related-crypto-material"} <= types
    sha1 = next(c for c in bom["components"] if c["name"] == "RSA-SHA1")
    assert {"name": "pqscan:status", "value": "classically-weak"} in sha1["properties"]
    assert sha1["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    refs = {c["bom-ref"] for c in bom["components"]}
    cert = next(c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate")
    assert cert["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"] in refs


def test_gate_thresholds():
    f = evaluate(ScanResult(saml=[scan_saml(str(FIXTURES / "saml-idp-legacy.xml"))]), "baseline")
    assert gate(f, "high") and gate(f, "low")
    assert not gate(f, "critical") and not gate(f, "never")


def test_cli_evidence_pack_and_exit_codes(run_cli, tmp_path):
    out = tmp_path / "ev"
    r = run_cli("scan", "--saml", str(FIXTURES / "saml-idp-legacy.xml"), "--out", str(out), "-q")
    assert r.returncode == 2, r.stderr  # high-severity failure gates the build
    assert "GATE FAILED" in r.stdout
    manifest = json.loads((out / "manifest.json").read_text())
    for name, digest in manifest["sha256"].items():
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest
    assert "raw/saml-0-metadata.xml" in manifest["sha256"]
    suites = ET.parse(out / "junit.xml").getroot()
    assert sum(int(s.get("failures")) for s in suites) == 3
    assert "PQS-SAML-001" in (out / "report.md").read_text()

    r = run_cli("scan", "--saml", str(FIXTURES / "saml-idp-legacy.xml"), "--out", str(out), "-q",
                "--fail-on", "critical")
    assert r.returncode == 0


def test_cli_nothing_to_scan(run_cli):
    assert run_cli("scan").returncode == 1
