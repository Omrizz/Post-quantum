"""Policy engine: evaluates rules (rules/*.yaml) against scan results -> findings."""

from __future__ import annotations

from datetime import datetime, timezone
from importlib import resources
from typing import Callable, Iterator

import yaml

from .algorithms import VULNERABLE, WEAK, is_pq
from .model import Finding, ScanResult, sev_rank
from .sizes import LIMITS, URL_LIMITS, jwt_size

PROFILES = ("baseline", "cnsa2")
CUTOFF_2030 = datetime(2030, 12, 31, 23, 59, 59, tzinfo=timezone.utc)

# a check yields (status, target, detail)
Check = Callable[[ScanResult, str], Iterator[tuple[str, str, str]]]
CHECKS: dict[str, Check] = {}


def check(name):
    def deco(fn):
        CHECKS[name] = fn
        return fn
    return deco


def load_rules(path: str | None = None) -> list[dict]:
    if path:
        with open(path) as f:
            return yaml.safe_load(f)["rules"]
    text = resources.files("pqscan.rules").joinpath("default.yaml").read_text()
    return yaml.safe_load(text)["rules"]


def evaluate(scan: ScanResult, profile: str = "baseline", rules_path: str | None = None) -> list[Finding]:
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile}; choose from {PROFILES}")
    findings = []
    for rule in load_rules(rules_path):
        if profile not in rule.get("profiles", PROFILES):
            continue
        sev = rule["severity"]
        sev = sev.get(profile, "medium") if isinstance(sev, dict) else sev
        fn = CHECKS.get(rule["check"])
        if fn is None:
            raise KeyError(f"rule {rule['id']} references unknown check {rule['check']}")
        for status, target, detail in fn(scan, profile):
            findings.append(Finding(rule_id=rule["id"], title=rule["title"],
                                    severity=sev if status in ("fail", "warn") else "info",
                                    status=status, target=target, detail=detail,
                                    refs=rule.get("refs", []), remediation=rule.get("remediation", "")))
    order = {"fail": 0, "error": 1, "warn": 2, "info": 3, "pass": 4}
    findings.sort(key=lambda f: (order[f.status], -sev_rank(f.severity), f.rule_id, f.target))
    return findings


def _names(algs) -> str:
    return ", ".join(dict.fromkeys(a.name for a in algs)) or "none"


# ============================================================== TLS checks
def _tls_ok(scan):
    """TLS results where at least one protocol version was negotiated."""
    for t in scan.tls:
        if any(v for v in t.versions.values()):
            yield t


@check("tls13_supported")
def _(scan, profile):
    for t in scan.tls:
        v = t.versions.get("TLSv1.3")
        if v is None:
            yield "error", t.target, "; ".join(t.errors) or "TLS 1.3 probe inconclusive"
        else:
            yield ("pass" if v else "fail"), t.target, f"TLS 1.3 {'negotiated' if v else 'not negotiated'}"


@check("legacy_tls_disabled")
def _(scan, profile):
    for t in _tls_ok(scan):
        on = [v for v in ("TLSv1.0", "TLSv1.1") if t.versions.get(v)]
        yield ("fail" if on else "pass"), t.target, (f"enabled: {', '.join(on)}" if on else "TLS 1.0/1.1 refused")


@check("tls12_disabled")
def _(scan, profile):
    for t in _tls_ok(scan):
        on = bool(t.versions.get("TLSv1.2"))
        yield ("fail" if on else "pass"), t.target, ("TLS 1.2 still accepted" if on else "TLS 1.2 refused")


def _supported_groups(t):
    from .algorithms import TLS_GROUP_BY_NAME, tls_group
    return [tls_group(TLS_GROUP_BY_NAME[n.lower()]) for n, ok in t.groups.items()
            if ok and n.lower() in TLS_GROUP_BY_NAME]


@check("pq_key_exchange")
def _(scan, profile):
    for t in _tls_ok(scan):
        pq = [g for g in _supported_groups(t) if is_pq(g)]
        if pq:
            yield "pass", t.target, f"PQ groups negotiated: {_names(pq)}"
        else:
            yield "fail", t.target, (f"only classical groups negotiated ({_names(_supported_groups(t))}); "
                                     "traffic is exposed to harvest-now-decrypt-later")


@check("cnsa2_key_exchange")
def _(scan, profile):
    for t in _tls_ok(scan):
        ok = [g for g in _supported_groups(t) if is_pq(g) and g.cnsa2]
        yield ("pass" if ok else "fail"), t.target, (
            f"ML-KEM-1024 groups: {_names(ok)}" if ok else "no ML-KEM-1024 group negotiated")


@check("pq_preferred")
def _(scan, profile):
    from .algorithms import TLS_GROUP_BY_NAME, tls_group
    for t in _tls_ok(scan):
        if not t.groups.get("X25519MLKEM768"):
            continue
        sel = t.selected_when_mixed
        if sel is None:
            yield "error", t.target, "preference probe inconclusive"
            continue
        alg = tls_group(TLS_GROUP_BY_NAME.get(sel.lower(), -1))
        yield ("pass" if is_pq(alg) else "fail"), t.target, (
            f"offered X25519MLKEM768 + x25519; server selected {sel}")


def _all_certs(scan):
    for t in scan.tls:
        for c in t.certs:
            yield t.target, c


@check("cert_classically_weak")
def _(scan, profile):
    by_target: dict[str, list[str]] = {}
    for target, c in _all_certs(scan):
        bad = by_target.setdefault(target, [])
        if c.key_alg.status == WEAK:
            bad.append(f"{c.position} key {c.key_alg.name}")
        if c.sig_alg.status == WEAK and c.position != "root":
            bad.append(f"{c.position} signature {c.sig_alg.name}")
    for target, bad in by_target.items():
        yield ("fail" if bad else "pass"), target, ("; ".join(bad) if bad else "no weak algorithms in chain")


@check("cert_quantum_vulnerable")
def _(scan, profile):
    by_target: dict[str, list[str]] = {}
    for target, c in _all_certs(scan):
        if c.position == "root":
            continue
        lst = by_target.setdefault(target, [])
        if c.key_alg.status in (VULNERABLE, WEAK):
            lst.append(f"{c.position} {c.key_alg.name}/{c.sig_alg.name}")
    for target, lst in by_target.items():
        yield ("fail" if lst else "pass"), target, (
            "quantum-vulnerable: " + "; ".join(lst) if lst else "chain uses PQ/hybrid keys")


def _beyond_2030(certs):
    out = []
    for c in certs:
        if c.key_alg.status in (VULNERABLE, WEAK) and datetime.fromisoformat(c.not_after) > CUTOFF_2030:
            out.append(f"{c.position} '{c.subject}' expires {c.not_after[:10]}")
    return out


@check("cert_beyond_2030")
def _(scan, profile):
    for t in scan.tls:
        if not t.certs:
            continue
        lst = _beyond_2030([c for c in t.certs if c.position != "root"])
        yield ("fail" if lst else "pass"), t.target, ("; ".join(lst) if lst else
                                                       "no quantum-vulnerable leaf/intermediate valid past 2030")


# ============================================================== OIDC checks
def _oidc_ok(scan):
    for o in scan.oidc:
        if o.errors and not o.raw.get("discovery"):
            continue
        yield o


@check("jose_weak_algs")
def _(scan, profile):
    for o in scan.oidc:
        if o.errors and not o.raw.get("discovery"):
            yield "error", o.target, "; ".join(o.errors)
            continue
        weak = [a for a in o.id_token_algs if a.status == WEAK]
        for field, algs in o.other_algs.items():
            weak += [a for a in algs if a.status == WEAK]
        yield ("fail" if weak else "pass"), o.target, (
            f"weak/unsigned algorithms advertised: {_names(weak)}" if weak else "no weak JOSE algorithms advertised")


@check("jwks_weak_keys")
def _(scan, profile):
    for o in _oidc_ok(scan):
        if not o.jwks:
            continue
        bad = [f"{k.kid or '?'} ({k.key_desc})" for k in o.jwks if k.kty == "oct" or k.alg.status == WEAK]
        yield ("fail" if bad else "pass"), o.target, ("weak/symmetric keys: " + ", ".join(bad) if bad
                                                       else f"{len(o.jwks)} key(s), none weak")


@check("oidc_pq_signing")
def _(scan, profile):
    for o in _oidc_ok(scan):
        pq = [a for a in o.id_token_algs if is_pq(a)]
        yield ("pass" if pq else "fail"), o.target, (
            f"PQ ID-token algs: {_names(pq)}" if pq else
            f"id_token_signing_alg_values_supported = [{_names(o.id_token_algs)}] (all quantum-vulnerable)")


@check("jwks_pq_key")
def _(scan, profile):
    for o in _oidc_ok(scan):
        pq = [k for k in o.jwks if is_pq(k.alg)]
        yield ("pass" if pq else "fail"), o.target, (
            "ML-DSA keys: " + ", ".join(f"{k.kid} ({k.alg.name})" for k in pq) if pq else
            f"JWKS keys: {', '.join(k.key_desc for k in o.jwks) or 'none'} (no ML-DSA)")


@check("oidc_cnsa2_signing")
def _(scan, profile):
    for o in _oidc_ok(scan):
        adv = any(a.name == "ML-DSA-87" for a in o.id_token_algs)
        key = any(k.alg.name == "ML-DSA-87" for k in o.jwks)
        ok = adv and key
        yield ("pass" if ok else "fail"), o.target, f"ML-DSA-87 advertised={adv}, key published={key}"


@check("jwt_size_headroom")
def _(scan, profile):
    cookie = LIMITS["browser cookie (per cookie, RFC 6265 practical minimum)"]
    for o in _oidc_ok(scan):
        sizes = o.token_sizes
        if not sizes:
            continue
        over = [a for a in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87") if sizes[a]["cookie_with_id_token"] > cookie]
        detail = ("est. JWT bytes: " + ", ".join(f"{a}={sizes[a]['jwt']}" for a in sizes)
                  + (f"; exceeds {cookie}-byte cookie limit: {', '.join(over)}" if over else ""))
        yield ("warn" if over else "pass"), o.target, detail


# ============================================================== SAML checks
def _entities(scan):
    for s in scan.saml:
        for e in s.entities:
            yield s, e


@check("saml_weak_algs")
def _(scan, profile):
    for s in scan.saml:
        if s.errors and not s.entities:
            yield "error", s.target, "; ".join(s.errors)
    for s, e in _entities(scan):
        weak = [a for a in e.signing_methods + e.digest_methods + e.metadata_signature if a.status == WEAK]
        weak += [c.sig_alg for c in e.certs if c.sig_alg.status == WEAK and c.subject != c.issuer]
        yield ("fail" if weak else "pass"), f"{s.target} [{e.entity_id}]", (
            f"weak algorithms: {_names(weak)}" if weak else "no weak XML-DSig algorithms found")


@check("saml_pq_signing")
def _(scan, profile):
    for s, e in _entities(scan):
        pq = [a for a in e.signing_methods if is_pq(a)] + [c.key_alg for c in e.certs if is_pq(c.key_alg)]
        basis = (f"declared: {_names(e.signing_methods)}" if e.signing_methods
                 else f"inferred from signing certs: {_names([c.key_alg for c in e.certs])}")
        yield ("pass" if pq else "fail"), f"{s.target} [{e.entity_id}]", (
            f"PQ signing: {_names(pq)}" if pq else f"no PQ signing ({basis})")


@check("saml_alg_declared")
def _(scan, profile):
    for s, e in _entities(scan):
        ok = bool(e.signing_methods)
        yield ("pass" if ok else "warn"), f"{s.target} [{e.entity_id}]", (
            f"declares: {_names(e.signing_methods)}" if ok else "no alg:SigningMethod in metadata")


@check("saml_redirect_size")
def _(scan, profile):
    soft, hard = URL_LIMITS.values()
    for s, e in _entities(scan):
        est = e.redirect_estimates
        if not est:
            continue
        m65, m87 = est.get("ML-DSA-65", 0), est.get("ML-DSA-87", 0)
        status = "fail" if m87 > hard else ("warn" if m65 > soft else "pass")
        yield status, f"{s.target} [{e.entity_id}]", (
            f"est. signed Redirect URL: RS256={est.get('RS256')}B, ML-DSA-65={m65}B, ML-DSA-87={m87}B "
            f"(limits: {soft}B conservative, {hard}B typical server)")


@check("saml_certs")
def _(scan, profile):
    for s, e in _entities(scan):
        if not e.certs:
            continue
        lst = _beyond_2030(e.certs) + [f"weak key {c.key_alg.name}" for c in e.certs if c.key_alg.status == WEAK]
        yield ("fail" if lst else "pass"), f"{s.target} [{e.entity_id}]", (
            "; ".join(lst) if lst else f"{len(e.certs)} signing cert(s) OK")


# ============================================================== RP checks
def _rp_ok(scan):
    for r in scan.rp:
        if r.errors and not r.baseline_alg:
            continue
        yield r


@check("rp_accepts_mldsa")
def _(scan, profile):
    for r in scan.rp:
        if not r.baseline_alg:
            yield "error", r.target, "; ".join(r.errors) or "baseline token not accepted"
            continue
        need = ["ML-DSA-87"] if profile == "cnsa2" else ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
        acc = [a for a in need if r.outcomes.get(a, {}).get("outcome") == "accepted"]
        rej = {a: r.outcomes[a]["outcome"] for a in need if a in r.outcomes and a not in acc}
        ok = bool(acc) if profile == "baseline" else len(acc) == len(need)
        yield ("pass" if ok else "fail"), r.target, (
            f"accepted: {', '.join(acc) or 'none'}" + (f"; not accepted: {rej}" if rej else ""))


@check("rp_header_headroom")
def _(scan, profile):
    # ML-DSA-87 ID token with a 1200-byte claim set (groups/roles make real tokens larger than minimal ones)
    need = len("Authorization: Bearer ") + jwt_size("ML-DSA-87", 1200)
    for r in _rp_ok(scan):
        if r.min_fail_header is None:
            yield "pass", r.target, f"accepted headers up to {r.max_ok_header} bytes (needed ~{need})"
        elif r.min_fail_header <= need:
            yield "fail", r.target, (f"requests fail above ~{r.max_ok_header} bytes ({r.fail_mode}); "
                                     f"an ML-DSA-87 ID token needs ~{need} bytes")
        elif r.min_fail_header - need < 1024:
            yield "warn", r.target, (f"limit ~{r.max_ok_header}-{r.min_fail_header} bytes ({r.fail_mode}) is within "
                                     f"1 KiB of the ~{need} bytes ML-DSA-87 needs; larger claim sets will break")
        else:
            yield "pass", r.target, (f"limit ~{r.max_ok_header}-{r.min_fail_header} bytes ({r.fail_mode}), "
                                     f"above the ~{need} bytes ML-DSA-87 needs")


@check("rp_fails_closed")
def _(scan, profile):
    for r in _rp_ok(scan):
        bad = {a: o["outcome"] for a, o in r.outcomes.items()
               if o["outcome"] == "server-error" or o["outcome"].startswith("connection-error")}
        yield ("fail" if bad else "pass"), r.target, (
            f"unexpected failures: {bad}" if bad else "unsupported algorithms rejected cleanly")


def summarize(findings: list[Finding]) -> dict:
    s = {"fail": 0, "warn": 0, "pass": 0, "error": 0, "info": 0, "by_severity": {}}
    for f in findings:
        s[f.status] += 1
        if f.status == "fail":
            s["by_severity"][f.severity] = s["by_severity"].get(f.severity, 0) + 1
    return s


def gate(findings: list[Finding], fail_on: str) -> bool:
    """True if the build should fail."""
    if fail_on == "never":
        return False
    return any(f.status == "fail" and sev_rank(f.severity) >= sev_rank(fail_on) for f in findings)

