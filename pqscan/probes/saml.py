"""SAML 2.0 metadata probe."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from ..algorithms import xmldsig_alg
from ..model import SamlEntity, SamlResult
from ..sizes import saml_redirect_len
from .fetch import fetch_bytes
from .x509util import cert_info_b64

NS = {
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "alg": "urn:oasis:names:tc:SAML:metadata:algsupport",
}
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
MAX_ENTITIES = 50


def _parse(xml: bytes) -> ET.Element:
    if b"<!DOCTYPE" in xml[:4096] or b"<!ENTITY" in xml[:4096]:
        raise ValueError("refusing metadata containing a DTD/entity declarations")
    return ET.fromstring(xml)


def _entity(el: ET.Element) -> SamlEntity:
    roles, certs, sso, seen = [], [], [], set()
    want_signed = None
    for tag, role in (("IDPSSODescriptor", "IdP"), ("SPSSODescriptor", "SP")):
        for rd in el.findall(f"md:{tag}", NS):
            roles.append(role)
            if role == "IdP" and rd.get("WantAuthnRequestsSigned") is not None:
                want_signed = rd.get("WantAuthnRequestsSigned") == "true"
            for kd in rd.findall("md:KeyDescriptor", NS):
                if kd.get("use") not in (None, "signing"):
                    continue
                for c in kd.findall(".//ds:X509Certificate", NS):
                    b64 = "".join((c.text or "").split())
                    if b64 and b64 not in seen:
                        seen.add(b64)
                        try:
                            certs.append(cert_info_b64(b64, "metadata"))
                        except Exception:  # noqa: BLE001
                            pass
            for svc in rd.findall("md:SingleSignOnService", NS) + rd.findall("md:AssertionConsumerService", NS):
                sso.append({"service": svc.tag.split("}")[1], "binding": svc.get("Binding", ""),
                            "location": svc.get("Location", "")})
    signing = [xmldsig_alg(e.get("Algorithm", "")) for e in el.iter(f"{{{NS['alg']}}}SigningMethod")]
    digest = [xmldsig_alg(e.get("Algorithm", "")) for e in el.iter(f"{{{NS['alg']}}}DigestMethod")]
    md_sig = []
    sig = el.find("ds:Signature/ds:SignedInfo", NS)
    if sig is not None:
        for t in ("ds:SignatureMethod", "ds:Reference/ds:DigestMethod"):
            e = sig.find(t, NS)
            if e is not None:
                md_sig.append(xmldsig_alg(e.get("Algorithm", "")))
    estimates = {}
    redirect = [s for s in sso if s["binding"] == REDIRECT and s["service"] == "SingleSignOnService"]
    if redirect:
        loc = redirect[0]["location"]
        for a in ("RS256", "ML-DSA-65", "ML-DSA-87"):
            estimates[a] = saml_redirect_len(loc, a)
    return SamlEntity(entity_id=el.get("entityID", ""), roles=roles, signing_methods=signing,
                      digest_methods=digest, metadata_signature=md_sig, certs=certs,
                      sso_bindings=sso, want_authn_signed=want_signed, redirect_estimates=estimates)


def scan_saml(target: str, timeout: float = 15.0) -> SamlResult:
    res = SamlResult(target=target)
    try:
        xml = fetch_bytes(target, timeout)
        root = _parse(xml)
        res.raw_xml = xml.decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        res.errors.append(f"metadata: {type(e).__name__}: {e}")
        return res
    tag = root.tag.split("}")[-1]
    if tag == "EntityDescriptor":
        ents = [root]
    elif tag == "EntitiesDescriptor":
        ents = root.findall(".//md:EntityDescriptor", NS)
        if len(ents) > MAX_ENTITIES:
            res.errors.append(f"aggregate has {len(ents)} entities; scanning first {MAX_ENTITIES}")
            ents = ents[:MAX_ENTITIES]
    else:
        res.errors.append(f"not SAML metadata (root element {tag})")
        return res
    res.entities = [_entity(e) for e in ents]
    return res
