"""pqscan command line.

  pqscan scan --tls login.example.com --oidc https://login.example.com/realms/acme --out pqscan-evidence
  pqscan scan --config pqscan.yml
  pqscan lab-idp --port 9400 --keys-dir lab-keys
"""

from __future__ import annotations

import argparse
import sys
import time

import yaml

from . import __version__
from .harness.lab_idp import LabIdP
from .harness.rp_probe import probe_rp
from .model import SEVERITIES, ScanResult
from .policy import PROFILES, evaluate, gate, summarize
from .probes.oidc import scan_oidc
from .probes.saml import scan_saml
from .probes.tls import scan_tls
from .report import render_markdown, step_summary_path, write_evidence

EXIT_OK, EXIT_ERROR, EXIT_GATE = 0, 1, 2


def _load_config(path: str | None) -> dict:
    if not path:
        return {}
    with open(path) as f:
        return yaml.safe_load(f) or {}


def _log(quiet: bool, msg: str) -> None:
    if not quiet:
        print(msg, file=sys.stderr, flush=True)


def cmd_scan(a) -> int:
    cfg = _load_config(a.config)
    targets = cfg.get("targets", {})
    tls = list(a.tls or []) + list(targets.get("tls", []))
    oidc = list(a.oidc or []) + list(targets.get("oidc", []))
    saml = list(a.saml or []) + list(targets.get("saml", []))
    rps = list(targets.get("relying_parties", []))
    if a.rp:
        rps.append({"url": a.rp, "audience": a.rp_audience, "placement": a.rp_placement})
    profile = a.profile or cfg.get("profile", "baseline")
    fail_on = a.fail_on or cfg.get("fail_on", "high")
    out = a.out or cfg.get("out", "pqscan-evidence")
    project = cfg.get("project", "pqscan-target")
    if not (tls or oidc or saml or rps):
        print("nothing to scan: pass --tls/--oidc/--saml/--rp or a --config with targets", file=sys.stderr)
        return EXIT_ERROR

    scan = ScanResult()
    t0 = time.time()
    for t in tls:
        _log(a.quiet, f"[tls]  {t}")
        scan.tls.append(scan_tls(t, timeout=a.timeout))
    for o in oidc:
        _log(a.quiet, f"[oidc] {o}")
        scan.oidc.append(scan_oidc(o, timeout=a.timeout))
    for s in saml:
        _log(a.quiet, f"[saml] {s}")
        scan.saml.append(scan_saml(s, timeout=a.timeout))
    if rps:
        lab = cfg.get("lab_idp", {})
        port = int(lab.get("port", a.lab_port))
        issuer = lab.get("issuer") or a.lab_issuer or f"http://127.0.0.1:{port}"
        idp = LabIdP(issuer, keys_dir=lab.get("keys_dir") or a.keys_dir)
        srv = idp.serve(lab.get("listen", "127.0.0.1"), port) if lab.get("serve", True) else None
        try:
            for rp in rps:
                _log(a.quiet, f"[rp]   {rp['url']}")
                scan.rp.append(probe_rp(rp["url"], idp, rp.get("audience") or "pqscan",
                                        rp.get("placement") or "bearer", timeout=a.timeout))
        finally:
            if srv:
                srv.shutdown()

    findings = evaluate(scan, profile, a.rules or cfg.get("rules"))
    failed = gate(findings, fail_on)
    paths = write_evidence(out, scan, findings, profile, failed, fail_on, project)
    md = render_markdown(scan, findings, profile, failed, fail_on)
    if (summary := step_summary_path()):
        with open(summary, "a") as f:
            f.write(md + "\n")

    s = summarize(findings)
    if not a.quiet:
        for f in findings:
            if f.status in ("fail", "warn", "error"):
                print(f"{f.status.upper():5} {f.severity:8} {f.rule_id:13} {f.target}\n      {f.detail}")
    print(f"\npqscan: {s['fail']} fail, {s['warn']} warn, {s['error']} error, {s['pass']} pass "
          f"[profile={profile}, gate={fail_on}] in {time.time() - t0:.1f}s -> "
          f"{'GATE FAILED' if failed else 'gate passed'}")
    print(f"evidence: {out}/ (report.html, report.md, cbom.cdx.json, findings.json, junit.xml, manifest.json)")
    return EXIT_GATE if failed else EXIT_OK


def cmd_lab_idp(a) -> int:
    issuer = a.issuer or f"http://{a.host}:{a.port}"
    idp = LabIdP(issuer, keys_dir=a.keys_dir)
    if a.export_jwks:
        import json
        with open(a.export_jwks, "w") as f:
            json.dump(idp.jwks(), f, indent=2)
        print(f"wrote {a.export_jwks}")
    if a.mint:
        print(idp.mint(a.mint, a.audience))
        return EXIT_OK
    idp.serve(a.host, a.port)
    print(f"lab IdP issuer={issuer} algs={','.join(idp.algs)}\n  {issuer}/.well-known/openid-configuration\n"
          f"  {issuer}/jwks\nCtrl-C to stop", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return EXIT_OK


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pqscan", description="Post-quantum readiness scanner for identity and TLS")
    p.add_argument("--version", action="version", version=f"pqscan {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan targets, evaluate policy, write evidence pack")
    s.add_argument("--config", "-c", help="pqscan.yml")
    s.add_argument("--tls", action="append", metavar="HOST[:PORT]")
    s.add_argument("--oidc", action="append", metavar="ISSUER_URL")
    s.add_argument("--saml", action="append", metavar="METADATA_URL_OR_FILE")
    s.add_argument("--rp", metavar="URL", help="relying-party endpoint to probe with lab-IdP tokens")
    s.add_argument("--rp-audience", default="pqscan")
    s.add_argument("--rp-placement", default="bearer", help="bearer | cookie:<name>")
    s.add_argument("--lab-port", type=int, default=9400)
    s.add_argument("--lab-issuer")
    s.add_argument("--keys-dir", help="persist lab IdP keys here (so the RP's trusted JWKS stays stable)")
    s.add_argument("--profile", choices=PROFILES)
    s.add_argument("--fail-on", choices=SEVERITIES + ["never"])
    s.add_argument("--rules", help="custom rules YAML")
    s.add_argument("--out", "-o")
    s.add_argument("--timeout", type=float, default=8.0)
    s.add_argument("--quiet", "-q", action="store_true")
    s.set_defaults(fn=cmd_scan)

    l = sub.add_parser("lab-idp", help="run the lab IdP (OIDC discovery + JWKS with ML-DSA keys)")
    l.add_argument("--host", default="127.0.0.1")
    l.add_argument("--port", type=int, default=9400)
    l.add_argument("--issuer")
    l.add_argument("--keys-dir", default="lab-keys")
    l.add_argument("--export-jwks", metavar="FILE")
    l.add_argument("--mint", metavar="ALG", help="print one token signed with ALG and exit")
    l.add_argument("--audience", default="pqscan")
    l.set_defaults(fn=cmd_lab_idp)

    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
