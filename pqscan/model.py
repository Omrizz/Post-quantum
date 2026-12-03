"""Shared result model: probe results, crypto assets and policy findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .algorithms import Alg

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)


@dataclass
class CertInfo:
    position: str               # leaf | intermediate | root | metadata
    subject: str
    issuer: str
    not_before: str
    not_after: str
    serial: str
    sha256: str
    key_alg: Alg
    sig_alg: Alg
    pem: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["key_alg"] = self.key_alg.to_dict()
        d["sig_alg"] = self.sig_alg.to_dict()
        d.pop("pem", None)
        return d


@dataclass
class TlsResult:
    target: str
    host: str
    port: int
    versions: dict[str, bool | None] = field(default_factory=dict)
    groups: dict[str, bool | None] = field(default_factory=dict)
    selected_when_mixed: str | None = None
    group_detail: dict[str, str] = field(default_factory=dict)
    certs: list[CertInfo] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class JwkInfo:
    kid: str | None
    kty: str
    use: str | None
    alg: Alg
    key_desc: str
    certs: list[CertInfo] = field(default_factory=list)


@dataclass
class OidcResult:
    target: str
    discovery_url: str = ""
    issuer: str = ""
    id_token_algs: list[Alg] = field(default_factory=list)
    other_algs: dict[str, list[Alg]] = field(default_factory=dict)
    jwks: list[JwkInfo] = field(default_factory=list)
    token_sizes: dict[str, dict[str, int]] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class SamlEntity:
    entity_id: str
    roles: list[str]
    signing_methods: list[Alg]
    digest_methods: list[Alg]
    metadata_signature: list[Alg]
    certs: list[CertInfo]
    sso_bindings: list[dict[str, str]]
    want_authn_signed: bool | None
    redirect_estimates: dict[str, int] = field(default_factory=dict)


@dataclass
class SamlResult:
    target: str
    entities: list[SamlEntity] = field(default_factory=list)
    raw_xml: str = ""
    errors: list[str] = field(default_factory=list)


@dataclass
class RpResult:
    target: str
    baseline_alg: str = ""
    outcomes: dict[str, dict[str, Any]] = field(default_factory=dict)
    max_ok_header: int | None = None
    min_fail_header: int | None = None
    fail_mode: str | None = None
    token_sizes: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    tls: list[TlsResult] = field(default_factory=list)
    oidc: list[OidcResult] = field(default_factory=list)
    saml: list[SamlResult] = field(default_factory=list)
    rp: list[RpResult] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str                 # fail | pass | warn | info | error
    target: str
    detail: str
    refs: list[str] = field(default_factory=list)
    remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def to_jsonable(obj):
    """Deep-convert dataclasses/Alg objects into JSON-friendly structures."""
    if isinstance(obj, Alg):
        return obj.to_dict()
    if isinstance(obj, CertInfo):
        return obj.to_dict()
    if hasattr(obj, "__dataclass_fields__"):
        return {k: to_jsonable(getattr(obj, k)) for k in obj.__dataclass_fields__ if k != "raw_xml"}
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    return obj
