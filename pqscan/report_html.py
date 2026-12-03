"""Self-contained HTML report (shareable with prospects; no JS framework, light/dark aware)."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape as e

from . import __version__
from .model import Finding, ScanResult
from .policy import summarize
from .report import DISCLAIMER
from .sizes import jwt_size

LAYERS = [
    ("TLS & certificates", ("PQS-TLS", "PQS-CERT")),
    ("OIDC / JWT", ("PQS-OIDC",)),
    ("SAML", ("PQS-SAML",)),
    ("Relying parties", ("PQS-RP",)),
]
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

CSS = """
:root{--bg:#f6f5fb;--panel:#fff;--fg:#1b1930;--muted:#625f78;--line:#e2e0ee;--accent:#5b3fd0;
--pass:#16794c;--pass-bg:#e1f4ea;--fail:#b3261e;--fail-bg:#fbe5e3;--warn:#8a5a00;--warn-bg:#fcefd2;
--err:#5c5a70;--err-bg:#ebeaf2;--bar:#5b3fd0;--bar-pq:#16794c;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#12111c;--panel:#1b1a29;--fg:#ecebf6;
--muted:#a3a1b8;--line:#2e2c42;--accent:#a08bff;--pass:#5fd49b;--pass-bg:#173326;--fail:#ff8b82;--fail-bg:#3a1c1b;
--warn:#f2c35c;--warn-bg:#3a2d10;--err:#b5b3c9;--err-bg:#262537;--bar:#a08bff;--bar-pq:#5fd49b;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#12111c;--panel:#1b1a29;--fg:#ecebf6;--muted:#a3a1b8;--line:#2e2c42;--accent:#a08bff;
--pass:#5fd49b;--pass-bg:#173326;--fail:#ff8b82;--fail-bg:#3a1c1b;--warn:#f2c35c;--warn-bg:#3a2d10;--err:#b5b3c9;
--err-bg:#262537;--bar:#a08bff;--bar-pq:#5fd49b;color-scheme:dark}
body{background:var(--bg);color:var(--fg);font:15px/1.55 Inter,system-ui,sans-serif;
padding-block:32px 56px;padding-left:max(16px,env(safe-area-inset-left,0px));padding-right:max(16px,env(safe-area-inset-right,0px))}
.wrap{max-width:980px;margin:0 auto;display:flex;flex-direction:column;gap:28px;min-width:0}
h1,h2,h3{font-family:"Space Grotesk",Inter,system-ui,sans-serif;text-wrap:balance;margin:0}
h1{font-size:clamp(1.7rem,4vw,2.3rem);letter-spacing:-.01em}h2{font-size:1.25rem}h3{font-size:1rem}
.eyebrow{font-size:.75rem;letter-spacing:.09em;text-transform:uppercase;color:var(--muted)}
.meta{color:var(--muted);font-size:.85rem;display:flex;flex-wrap:wrap;gap:4px 18px}
.verdict{display:flex;flex-wrap:wrap;gap:14px 28px;align-items:center;background:var(--panel);border:1px solid var(--line);
border-radius:10px;padding:20px 22px}
.verdict .big{font:700 1.5rem "Space Grotesk",Inter,sans-serif;padding:6px 14px;border-radius:8px}
.verdict .big.bad{background:var(--fail-bg);color:var(--fail)}.verdict .big.ok{background:var(--pass-bg);color:var(--pass)}
.counts{display:flex;gap:22px;flex-wrap:wrap;font-variant-numeric:tabular-nums}
.counts b{font-size:1.6rem;display:block;line-height:1.1}.counts span{color:var(--muted);font-size:.8rem}
.layers{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
.layer{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 18px;display:flex;flex-direction:column;gap:10px;min-width:0}
.layer .row{display:flex;gap:6px;flex-wrap:wrap}
.layer.none{opacity:.55}
.seg{display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--line)}
.seg i{display:block}
.pill{display:inline-block;font-size:.72rem;font-weight:600;padding:2px 8px;border-radius:99px;white-space:nowrap}
.pill.fail{background:var(--fail-bg);color:var(--fail)}.pill.pass{background:var(--pass-bg);color:var(--pass)}
.pill.warn{background:var(--warn-bg);color:var(--warn)}.pill.error,.pill.info{background:var(--err-bg);color:var(--err)}
.sev{font-size:.7rem;text-transform:uppercase;letter-spacing:.06em;font-weight:700;color:var(--muted)}
.sev.critical,.sev.high{color:var(--fail)}.sev.medium{color:var(--warn)}
section{display:flex;flex-direction:column;gap:12px;min-width:0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px 20px;min-width:0}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.88rem}
th{text-align:left;font-size:.72rem;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:600}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}
td.mono,.mono{font-family:var(--mono);font-size:.8rem;overflow-wrap:anywhere}
.chart{display:flex;flex-direction:column;gap:10px}
.crow{display:grid;grid-template-columns:96px 1fr 72px;gap:12px;align-items:center;font-size:.85rem}
.track{position:relative;height:22px;background:var(--line);border-radius:4px}
.track b{position:absolute;inset:0 auto 0 0;border-radius:4px;background:var(--bar)}
.track b.pq{background:var(--bar-pq)}
.mark{position:absolute;top:-4px;bottom:-4px;width:0;border-left:2px dashed var(--muted)}
.mark span{position:absolute;top:100%;left:4px;font-size:.68rem;color:var(--muted);white-space:nowrap;margin-top:2px}
.legend{font-size:.8rem;color:var(--muted);padding-top:14px}
details{border-top:1px solid var(--line);padding:10px 0}details:first-of-type{border-top:0}
summary{cursor:pointer;display:flex;flex-wrap:wrap;gap:8px 12px;align-items:baseline}
summary:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
details .body{padding:8px 0 4px 0;color:var(--muted);font-size:.88rem}
.refs{font-size:.8rem}
footer{color:var(--muted);font-size:.78rem;border-top:1px solid var(--line);padding-top:16px}
@media (max-width:520px){.crow{grid-template-columns:1fr 64px}.crow .lbl{grid-column:1/-1}}
"""

FONTS = ('<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600'
         '&family=Space+Grotesk:wght@600;700&display=swap">')


def _layer_of(f: Finding) -> str:
    for name, prefixes in LAYERS:
        if f.rule_id.startswith(prefixes):
            return name
    return "Other"


def _layers(findings: list[Finding]) -> str:
    out = []
    for name, _ in LAYERS:
        fs = [f for f in findings if _layer_of(f) == name]
        if not fs:
            out.append(f'<div class="layer none"><h3>{e(name)}</h3><span class="meta">not scanned</span></div>')
            continue
        n = {k: sum(f.status == k for f in fs) for k in ("fail", "warn", "error", "pass")}
        tot = len(fs)
        seg = "".join(f'<i style="width:{n[k] / tot * 100:.1f}%;background:var(--{c})"></i>'
                      for k, c in (("fail", "fail"), ("warn", "warn"), ("error", "err"), ("pass", "pass")) if n[k])
        pills = "".join(f'<span class="pill {k}">{n[k]} {k}</span>' for k in ("fail", "warn", "error", "pass") if n[k])
        out.append(f'<div class="layer"><h3>{e(name)}</h3><div class="seg" role="img" '
                   f'aria-label="{n["fail"]} failed of {tot} checks">{seg}</div><div class="row">{pills}</div></div>')
    return '<div class="layers">' + "".join(out) + "</div>"


def _chart() -> str:
    """Token-size bars to one scale, with the common transport limits drawn on the same axis."""
    algs = ["ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    sizes = {a: len("Authorization: Bearer ") + jwt_size(a, 800) for a in algs}
    axis = 16384
    marks = [(4096, "4 KiB cookie"), (8192, "8 KiB header")]
    rows = []
    for a in algs:
        pct = sizes[a] / axis * 100
        pq = " pq" if a.startswith("ML-DSA") else ""
        m = "".join(f'<div class="mark" style="left:{v / axis * 100:.2f}%"><span>{lbl}</span></div>' for v, lbl in marks)
        rows.append(f'<div class="crow"><span class="lbl">{a}</span><div class="track">'
                    f'<b class="{pq.strip()}" style="width:{pct:.1f}%"></b>{m}</div>'
                    f'<span class="mono">{sizes[a]:,} B</span></div>')
    return ('<div class="chart">' + "".join(rows) + '</div><p class="legend">Bearer-token header size for an ID token with an '
            '800-byte claim set (bars to scale, 0 to 16 KiB). Green = post-quantum signature. Dashed lines are common defaults '
            "(nginx and Apache allow about 8 KiB per header line).</p>")


def _findings(findings: list[Finding]) -> str:
    issues = [f for f in findings if f.status in ("fail", "warn", "error")]
    if not issues:
        return '<p class="card">No failing checks.</p>'
    issues.sort(key=lambda f: ({"fail": 0, "error": 1, "warn": 2}[f.status], SEV_ORDER.index(f.severity), f.rule_id))
    rows = []
    for f in issues:
        rows.append(
            f'<details><summary><span class="pill {f.status}">{f.status}</span>'
            f'<span class="sev {f.severity}">{f.severity}</span>'
            f'<strong>{e(f.rule_id)} {e(f.title)}</strong></summary>'
            f'<div class="body"><div class="mono">{e(f.target)}</div><p>{e(f.detail)}</p>'
            f'<p><strong>Fix:</strong> {e(f.remediation)}</p>'
            f'<p class="refs">References: {e("; ".join(f.refs))}</p></div></details>')
    return '<div class="card">' + "".join(rows) + "</div>"


def _inventory(scan: ScanResult) -> str:
    parts = []
    if scan.tls:
        rows = []
        for t in scan.tls:
            pq = [g for g, ok in t.groups.items() if ok and ("MLKEM" in g)]
            vers = ", ".join(v.replace("TLSv", "") for v, ok in t.versions.items() if ok) or "none"
            leaf = next((c for c in t.certs if c.position == "leaf"), None)
            rows.append(f'<tr><td class="mono">{e(t.target)}</td><td>{e(vers)}</td>'
                        f'<td>{"<span class=\"pill pass\">" + e(", ".join(pq)) + "</span>" if pq else "<span class=\"pill fail\">classical only</span>"}</td>'
                        f'<td>{e(leaf.key_alg.name) if leaf else "-"}</td><td>{e(leaf.not_after[:10]) if leaf else "-"}</td></tr>')
        parts.append('<h3>TLS endpoints</h3><div class="card scroll"><table><thead><tr><th>Target</th><th>TLS versions</th>'
                     '<th>PQ key exchange</th><th>Leaf key</th><th>Expires</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>")
    if scan.oidc:
        rows = []
        for o in scan.oidc:
            algs = ", ".join(a.name for a in o.id_token_algs) or "-"
            pq = any(a.status in ("pqc", "hybrid") for a in o.id_token_algs)
            rows.append(f'<tr><td class="mono">{e(o.target)}</td><td>{e(algs)}</td>'
                        f'<td><span class="pill {"pass" if pq else "fail"}">{"ML-DSA available" if pq else "none"}</span></td>'
                        f'<td>{len(o.jwks)}</td></tr>')
        parts.append('<h3>OIDC providers</h3><div class="card scroll"><table><thead><tr><th>Issuer</th><th>ID-token algorithms</th>'
                     '<th>Post-quantum</th><th>JWKS keys</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>")
    if scan.rp:
        rows = []
        for r in scan.rp:
            cell = "".join(f'<span class="pill {"pass" if o["outcome"] == "accepted" else "fail"}" title="{e(o["outcome"])}">{e(a)}</span> '
                           for a, o in r.outcomes.items())
            lim = f"{r.max_ok_header:,}-{r.min_fail_header:,} B" if r.min_fail_header else "no limit found"
            rows.append(f'<tr><td class="mono">{e(r.target)}</td><td>{cell}</td><td>{lim}</td></tr>')
        parts.append('<h3>Relying parties</h3><div class="card scroll"><table><thead><tr><th>Endpoint</th><th>Token accepted</th>'
                     '<th>Header limit</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>")
    if scan.saml:
        rows = []
        for s in scan.saml:
            for en in s.entities:
                rows.append(f'<tr><td class="mono">{e(en.entity_id)}</td><td>{e(", ".join(a.name for a in en.signing_methods) or "not declared")}</td>'
                            f'<td>{e(", ".join(c.key_alg.name + " to " + c.not_after[:10] for c in en.certs))}</td></tr>')
        parts.append('<h3>SAML entities</h3><div class="card scroll"><table><thead><tr><th>Entity</th><th>Signing methods</th>'
                     '<th>Signing certificates</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>")
    return "".join(parts)


def render_html(scan: ScanResult, findings: list[Finding], profile: str, failed: bool, fail_on: str,
                project: str = "", fragment: bool = False, generated: str | None = None) -> str:
    s = summarize(findings)
    when = generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    title = "PQC Readiness Report"
    body = f"""
<div class="wrap">
  <header><div class="eyebrow">pqscan {e(__version__)} · profile {e(profile)}</div>
  <h1>{e(title)}{" · " + e(project) if project else ""}</h1>
  <div class="meta"><span>Generated {e(when)}</span><span>Gate: fail on {e(fail_on)}</span></div></header>
  <div class="verdict"><div class="big {"bad" if failed else "ok"}">{"Gate failed" if failed else "Gate passed"}</div>
  <div class="counts"><div><b>{s["fail"]}</b><span>failed</span></div><div><b>{s["warn"]}</b><span>warnings</span></div>
  <div><b>{s["error"]}</b><span>inconclusive</span></div><div><b>{s["pass"]}</b><span>passed</span></div></div></div>
  <section><h2>Readiness by layer</h2>{_layers(findings)}</section>
  <section><h2>What post-quantum signatures do to token size</h2><div class="card">{_chart()}</div></section>
  <section><h2>Findings</h2>{_findings(findings)}</section>
  <section><h2>Inventory</h2>{_inventory(scan)}</section>
  <footer>{e(DISCLAIMER)}</footer>
</div>"""
    if fragment:
        return (f'<title>{title}</title>\n<meta name="claude:viewport-fit-sides" content="cover">\n{FONTS}\n'
                f"<style>{CSS}</style>\n{body}")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>{FONTS}'
            f"<style>{CSS}</style></head><body>{body}</body></html>")
