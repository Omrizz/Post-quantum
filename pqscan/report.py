"""Report writers: Markdown (humans / MR comments / job summary), JUnit XML (CI), evidence pack."""

from __future__ import annotations

import hashlib
import json
import os
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .algorithms import is_pq
from .cbom import build_cbom
from .model import Finding, ScanResult, to_jsonable
from .policy import summarize

ICON = {"fail": "❌", "warn": "⚠️", "error": "🛑", "pass": "✅", "info": "ℹ️"}
DISCLAIMER = ("pqscan maps findings to published requirements; it does not certify compliance with "
              "CNSA 2.0, OMB M-26-15, NIST IR 8547 or any other framework. Clause references must be "
              "verified against primary sources, and a qualified reviewer should check results before "
              "they are used in an attestation.")


def _esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _yn(v) -> str:
    return {True: "✅ yes", False: "❌ no", None: "? n/a"}[v]


def render_markdown(scan: ScanResult, findings: list[Finding], profile: str, failed: bool,
                    fail_on: str) -> str:
    s = summarize(findings)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        "# pqscan: post-quantum readiness report",
        "",
        f"**Profile:** `{profile}` · **Gate:** fail on `{fail_on}` → "
        f"**{'FAILED' if failed else 'PASSED'}** · **Generated:** {now} · pqscan {__version__}",
        "",
        f"| ❌ fail | ⚠️ warn | 🛑 error | ✅ pass |\n|---|---|---|---|\n| {s['fail']} | {s['warn']} | {s['error']} | {s['pass']} |",
        "",
    ]
    if s["by_severity"]:
        out.append("Failures by severity: " + ", ".join(
            f"**{k}** {v}" for k, v in sorted(s["by_severity"].items(), key=lambda kv: -["info", "low", "medium", "high", "critical"].index(kv[0]))))
        out.append("")
    issues = [f for f in findings if f.status in ("fail", "warn", "error")]
    out += ["## Findings", ""]
    if issues:
        out.append("| | Severity | Rule | Target | Detail |\n|---|---|---|---|---|")
        for f in issues:
            out.append(f"| {ICON[f.status]} | {f.severity} | **{f.rule_id}** {_esc(f.title)} | `{_esc(f.target)}` | {_esc(f.detail)} |")
        out += ["", "### Remediation and references", ""]
        seen = set()
        for f in issues:
            if f.rule_id in seen:
                continue
            seen.add(f.rule_id)
            out.append(f"- **{f.rule_id}** {f.remediation}  \n  _Refs:_ {'; '.join(f.refs)}")
    else:
        out.append("No failing checks.")
    passed = [f for f in findings if f.status == "pass"]
    if passed:
        out += ["", f"<details><summary>{len(passed)} passing checks</summary>", "",
                "| Rule | Target | Detail |\n|---|---|---|"]
        out += [f"| {f.rule_id} {_esc(f.title)} | `{_esc(f.target)}` | {_esc(f.detail)} |" for f in passed]
        out += ["", "</details>"]

    out += ["", "## Inventory", ""]
    for t in scan.tls:
        out += [f"### TLS `{t.target}`", ""]
        out.append("| Version | Accepted |\n|---|---|")
        out += [f"| {v} | {_yn(ok)} |" for v, ok in t.versions.items()]
        out.append("")
        out.append("| Key-exchange group | Negotiated | Detail |\n|---|---|---|")
        out += [f"| {g} | {_yn(ok)} | {_esc(t.group_detail.get(g, ''))} |" for g, ok in t.groups.items()]
        if t.selected_when_mixed:
            out.append(f"\nOffered X25519MLKEM768 + x25519 → server chose **{t.selected_when_mixed}**.")
        if t.certs:
            out += ["", "| Cert | Subject | Key | Signature | Expires |\n|---|---|---|---|---|"]
            out += [f"| {c.position} | {_esc(c.subject)} | {c.key_alg.name} ({c.key_alg.status}) | "
                    f"{c.sig_alg.name} | {c.not_after[:10]} |" for c in t.certs]
        for e in t.errors:
            out.append(f"\n> 🛑 {e}")
        out.append("")
    for o in scan.oidc:
        out += [f"### OIDC `{o.target}`", "", f"Issuer: `{o.issuer}`", ""]
        out.append("ID-token algs: " + (", ".join(
            f"`{a.name}`{' 🟢' if is_pq(a) else ''}" for a in o.id_token_algs) or "none"))
        if o.jwks:
            out += ["", "| kid | Key | Alg | Status |\n|---|---|---|---|"]
            out += [f"| `{k.kid}` | {k.key_desc} | {k.alg.name} | {k.alg.status} |" for k in o.jwks]
        if o.token_sizes:
            out += ["", "Estimated ID-token sizes (800-byte payload):", "",
                    "| Alg | JWT | Authorization header | id_token cookie |\n|---|---|---|---|"]
            out += [f"| {a} | {v['jwt']} | {v['authorization_header']} | {v['cookie_with_id_token']} |"
                    for a, v in o.token_sizes.items()]
        for e in o.errors:
            out.append(f"\n> 🛑 {e}")
        out.append("")
    for sm in scan.saml:
        out += [f"### SAML `{sm.target}`", ""]
        for e in sm.entities:
            out.append(f"- **{e.entity_id}** ({'/'.join(e.roles) or '?'}): signing methods "
                       f"[{', '.join(a.name for a in e.signing_methods) or 'not declared'}], certs "
                       f"[{', '.join(f'{c.key_alg.name} → {c.not_after[:10]}' for c in e.certs)}]")
        for e in sm.errors:
            out.append(f"\n> 🛑 {e}")
        out.append("")
    for r in scan.rp:
        out += [f"### Relying party `{r.target}`", "",
                "| Token alg | Outcome | HTTP | Token bytes |\n|---|---|---|---|"]
        out += [f"| {a} | {o['outcome']} | {o['status'] or '-'} | {o['token_bytes']} |" for a, o in r.outcomes.items()]
        if r.baseline_alg:
            out.append(f"\nHeader ladder ({r.baseline_alg}): largest accepted {r.max_ok_header} B; "
                       f"first failure {r.min_fail_header or 'none'} B {r.fail_mode or ''}")
        for e in r.errors:
            out.append(f"\n> 🛑 {e}")
        out.append("")
    out += ["---", f"_{DISCLAIMER}_", ""]
    return "\n".join(out)


def render_junit(findings: list[Finding]) -> str:
    suites = ET.Element("testsuites", name="pqscan")
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.rule_id.split("-")[1], []).append(f)
    for name, fs in groups.items():
        ts = ET.SubElement(suites, "testsuite", name=f"pqscan.{name}", tests=str(len(fs)),
                           failures=str(sum(f.status == "fail" for f in fs)),
                           errors=str(sum(f.status == "error" for f in fs)))
        for f in fs:
            tc = ET.SubElement(ts, "testcase", classname=f"pqscan.{name}.{f.rule_id}",
                               name=f"{f.rule_id} {f.title} [{f.target}]")
            if f.status == "fail":
                ET.SubElement(tc, "failure", message=f"[{f.severity}] {f.detail}", type=f.severity).text = (
                    f"{f.detail}\n\nRemediation: {f.remediation}\nRefs: {'; '.join(f.refs)}")
            elif f.status == "error":
                ET.SubElement(tc, "error", message=f.detail)
            elif f.status in ("warn", "info"):
                ET.SubElement(tc, "system-out").text = f"{f.status.upper()}: {f.detail}"
    ET.indent(suites)
    return ET.tostring(suites, encoding="unicode", xml_declaration=True)


def render_html(*a, **kw) -> str:
    from .report_html import render_html as _r  # lazy: report_html imports DISCLAIMER from this module
    return _r(*a, **kw)


def write_evidence(out_dir: str, scan: ScanResult, findings: list[Finding], profile: str,
                   failed: bool, fail_on: str, project: str = "pqscan-target") -> dict[str, str]:
    root = Path(out_dir)
    raw = root / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    files: dict[str, str | bytes] = {
        "report.md": render_markdown(scan, findings, profile, failed, fail_on),
        "findings.json": json.dumps({"profile": profile, "fail_on": fail_on, "gate_failed": failed,
                                     "summary": summarize(findings),
                                     "findings": [f.to_dict() for f in findings]}, indent=2),
        "scan.json": json.dumps(to_jsonable(scan), indent=2, default=str),
        "cbom.cdx.json": json.dumps(build_cbom(scan, project), indent=2),
        "junit.xml": render_junit(findings),
        "report.html": render_html(scan, findings, profile, failed, fail_on, project if project != "pqscan-target" else ""),
    }
    for i, o in enumerate(scan.oidc):
        for k in ("discovery", "jwks"):
            if k in o.raw:
                files[f"raw/oidc-{i}-{k}.json"] = json.dumps(o.raw[k], indent=2)
    for i, sm in enumerate(scan.saml):
        if sm.raw_xml:
            files[f"raw/saml-{i}-metadata.xml"] = sm.raw_xml
    for i, t in enumerate(scan.tls):
        if t.certs:
            files[f"raw/tls-{i}-chain.pem"] = "".join(c.pem for c in t.certs)
    manifest = {}
    for name, content in files.items():
        data = content.encode() if isinstance(content, str) else content
        (root / name).write_bytes(data)
        manifest[name] = hashlib.sha256(data).hexdigest()
    (root / "manifest.json").write_text(json.dumps({
        "tool": f"pqscan {__version__}", "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "profile": profile, "sha256": manifest}, indent=2))
    return {n: str(root / n) for n in list(files) + ["manifest.json"]}


def step_summary_path() -> str | None:
    return os.environ.get("GITHUB_STEP_SUMMARY")
