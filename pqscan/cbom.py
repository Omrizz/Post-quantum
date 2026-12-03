"""CycloneDX 1.6 CBOM (cryptographic bill of materials) builder.

The federal CBOM minimum elements (EO 14412, due ~March 2027) are not published
yet; this emits standard CycloneDX 1.6 cryptographic-asset components and will
need a profile update once those elements land.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .algorithms import TLS_GROUP_BY_NAME, Alg, tls_group
from .model import CertInfo, ScanResult

PRIMITIVE = {"key-agreement": "key-agree", "signature": "signature", "kem": "kem",
             "hash": "hash", "mac": "mac", "none": "other", "unknown": "unknown"}
FUNCTIONS = {"signature": ["sign", "verify"], "kem": ["keygen", "encapsulate", "decapsulate"],
             "key-agreement": ["keygen"], "hash": ["digest"], "mac": ["tag"]}


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", s.lower()).strip("-")


class CbomBuilder:
    def __init__(self, project: str = "pqscan-target"):
        self.project = project
        self.components: dict[str, dict] = {}
        self.deps: dict[str, set[str]] = {}

    def _props(self, **kv) -> list[dict]:
        return [{"name": f"pqscan:{k}", "value": str(v)} for k, v in kv.items() if v not in (None, "")]

    def algorithm(self, alg: Alg, target: str) -> str:
        ref = f"crypto/algorithm/{_slug(alg.name)}"
        comp = self.components.get(ref)
        if comp is None:
            ap = {"primitive": PRIMITIVE.get(alg.primitive, "other"),
                  "cryptoFunctions": FUNCTIONS.get(alg.primitive, ["unknown"])}
            if alg.parameter:
                ap["parameterSetIdentifier"] = alg.parameter
            if alg.nist_level is not None:
                ap["nistQuantumSecurityLevel"] = alg.nist_level
            cp = {"assetType": "algorithm", "algorithmProperties": ap}
            if alg.oid:
                cp["oid"] = alg.oid
            comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": alg.name, "cryptoProperties": cp,
                    "properties": self._props(status=alg.status, family=alg.family, cnsa2=str(alg.cnsa2).lower(),
                                              note=alg.note)}
            self.components[ref] = comp
        comp["properties"].append({"name": "pqscan:occurrence", "value": target})
        return ref

    def certificate(self, c: CertInfo, target: str) -> str:
        ref = f"crypto/certificate/{c.sha256[:16]}"
        if ref not in self.components:
            self.components[ref] = {
                "type": "cryptographic-asset", "bom-ref": ref, "name": c.subject or c.sha256[:16],
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                    "subjectName": c.subject, "issuerName": c.issuer,
                    "notValidBefore": c.not_before, "notValidAfter": c.not_after,
                    "signatureAlgorithmRef": self.algorithm(c.sig_alg, target),
                    "subjectPublicKeyRef": self.algorithm(c.key_alg, target),
                    "certificateFormat": "X.509"}},
                "properties": self._props(position=c.position, sha256=c.sha256, occurrence=target)}
        return ref

    def protocol(self, name: str, version: str, target: str, refs: list[str]) -> str:
        ref = f"crypto/protocol/{name}-{version}@{_slug(target)}"
        self.components[ref] = {
            "type": "cryptographic-asset", "bom-ref": ref, "name": f"{name.upper()} {version} @ {target}",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                "type": name, "version": version, "cryptoRefArray": refs}},
            "properties": self._props(occurrence=target)}
        return ref

    def related(self, name: str, kind: str, target: str, refs: list[str], **props) -> str:
        ref = f"crypto/{kind}/{_slug(target)}"
        self.components[ref] = {
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": {"type": kind}},
            "properties": self._props(occurrence=target, **props)}
        self.deps.setdefault(ref, set()).update(refs)
        return ref

    def build(self) -> dict:
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "tools": {"components": [{"type": "application", "name": "pqscan", "version": __version__}]},
                "component": {"type": "application", "bom-ref": "target", "name": self.project},
            },
            "components": list(self.components.values()),
            "dependencies": [{"ref": "target", "dependsOn": sorted(self.components)}]
            + [{"ref": k, "dependsOn": sorted(v)} for k, v in self.deps.items()],
        }


def build_cbom(scan: ScanResult, project: str = "pqscan-target") -> dict:
    b = CbomBuilder(project)
    for t in scan.tls:
        for ver, ok in t.versions.items():
            if not ok:
                continue
            refs = []
            if ver == "TLSv1.3":
                refs = [b.algorithm(tls_group(TLS_GROUP_BY_NAME[n.lower()]), t.target)
                        for n, g in t.groups.items() if g and n.lower() in TLS_GROUP_BY_NAME]
            refs += [b.certificate(c, t.target) for c in t.certs]
            b.protocol("tls", ver.replace("TLSv", ""), t.target, refs)
    for o in scan.oidc:
        refs = [b.algorithm(a, o.target) for a in o.id_token_algs]
        for k in o.jwks:
            refs.append(b.algorithm(k.alg, o.target))
            refs += [b.certificate(c, o.target) for c in k.certs]
        if o.raw.get("discovery"):
            b.related(f"OIDC provider {o.issuer or o.target}", "oidc-provider", o.target, refs, issuer=o.issuer)
    for s in scan.saml:
        for e in s.entities:
            refs = [b.algorithm(a, s.target) for a in e.signing_methods + e.digest_methods + e.metadata_signature]
            refs += [b.certificate(c, s.target) for c in e.certs]
            b.related(f"SAML entity {e.entity_id}", "saml-entity", f"{s.target}#{e.entity_id}", refs,
                      roles=",".join(e.roles))
    return b.build()
