# pqscan: post-quantum readiness testing for identity and TLS

**Status: proof of concept (v0.1).** This is the "PQC-ready SSO" wedge (idea #1) from the NSA post-quantum opportunity brief.

pqscan answers the question SaaS vendors now get in PQC questionnaires: *"Are your login, tokens, certificates and TLS post-quantum ready?"* It answers with tests and evidence, not a self-assessment:

| Layer | What pqscan does |
|---|---|
| **TLS** | Hand-built TLS 1.3 ClientHellos with real ML-KEM key shares check which groups the server actually negotiates. It tests `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and pure `MLKEM768`/`MLKEM1024`, plus whether the server *prefers* PQ, which TLS versions it accepts, and the certificate-chain algorithms and expiry. It works even where the local OpenSSL predates PQ. |
| **OIDC / JWT** | Reads discovery and JWKS. Classifies advertised `alg`s and published keys, including RFC 9964 `kty: AKP` ML-DSA keys. Flags `alg: none`, published symmetric keys and RSA < 2048, and estimates ML-DSA token sizes against cookie and header limits. |
| **SAML** | Reads metadata: `alg:SigningMethod`/`DigestMethod`, the metadata signature, and signing-cert keys and expiry. Estimates whether ML-DSA-signed HTTP-Redirect URLs still fit URL limits. |
| **Relying parties** | A **lab IdP** mints RS256/ES256/ML-DSA-44/65/87 tokens and serves JWKS. The **RP probe** sends them to your staging API and records accepted, rejected, too-large or crashed. It then bisects the real header-size limit on the path (CDN → WAF → LB → app) and compares it with what an ML-DSA-87 token needs. |
| **Policy** | `pqscan/rules/default.yaml` has one check per requirement, each mapped to its source (NSA CSA PP-26-4956 actions, CNSA 2.0, EO 14412, OMB M-26-15, NIST IR 8547/8587, RFC 9964, FIPS 203/204). Two profiles: `baseline` (commercial/civilian; hybrid counts as PQ) and `cnsa2` (NSS flow-down: ML-KEM-1024, ML-DSA-87). |
| **Evidence** | Each run writes `report.md`, a CycloneDX 1.6 **CBOM** (`cbom.cdx.json`), `findings.json`, `junit.xml`, raw artefacts (discovery, JWKS, metadata, PEM chains) and a SHA-256 `manifest.json`. |
| **CI** | GitHub Action (`action.yml`) and GitLab CI component (`templates/pqscan/template.yml`). Exit code `2` fails the build when the policy gate trips. |

pqscan never implements cryptography. Key shares, signatures and parsing come from pyca/cryptography (OpenSSL), and the TLS probe never completes a handshake.

## Quick start

```bash
pip install -e ".[dev]"          # Python >= 3.10, cryptography >= 47 (ML-KEM / ML-DSA)

pqscan scan --tls login.example.com --oidc https://login.example.com/realms/acme \
            --saml https://login.example.com/realms/acme/protocol/saml/descriptor
pqscan scan --config pqscan.yml --profile cnsa2 --fail-on medium
```

See [`pqscan.example.yml`](pqscan.example.yml) for the config format, including relying-party targets.

### Full local demo (no external network)

```bash
./examples/demo.sh            # or: ./examples/demo.sh cnsa2
```

This starts the following, then scans them all:

- a **PQ-hybrid** TLS server and a **classical** one (Node with OpenSSL 3.5);
- the lab IdP;
- a **legacy** relying party (RS256/ES256 only, 8 KiB header limit, like nginx defaults) and a **PQ-ready** one;
- a legacy SAML IdP metadata fixture.

Output from that run: [`docs/sample-evidence/report.md`](docs/sample-evidence/report.md) and [`cbom.cdx.json`](docs/sample-evidence/cbom.cdx.json).

### Testing a real relying party

1. Run the lab IdP with stable keys: `pqscan lab-idp --keys-dir lab-keys --export-jwks lab-jwks.json`.
2. In **staging**, configure the RP/API gateway to trust that issuer, or the exported JWKS.
3. Run `pqscan scan --rp https://staging-api.example.com/me --keys-dir lab-keys`, or add it under `relying_parties` in the config.

If the RS256 baseline token isn't accepted, the result is reported as **error (inconclusive)** rather than pass or fail.

## CI

**GitHub**

```yaml
- uses: omrizz/post-quantum@main
  with:
    config: pqscan.yml
    profile: baseline
    fail-on: high
```

The report is appended to the job summary, and the evidence pack is uploaded as an artifact.

**GitLab** (CI/CD catalog component)

```yaml
include:
  - component: $CI_SERVER_FQDN/<group>/pqscan/pqscan@main
    inputs: { config: pqscan.yml, profile: cnsa2 }
```

Findings appear in the merge-request JUnit widget, and the evidence pack is kept as an artifact.

## Checks

| ID | Check | baseline | cnsa2 |
|---|---|---|---|
| PQS-TLS-001/002/003 | TLS 1.3 on; TLS 1.0/1.1 off; TLS 1.2 off | high / high / low | high / high / medium |
| PQS-TLS-004 | PQ or hybrid key exchange negotiable | high | high |
| PQS-TLS-005 | ML-KEM-1024 group negotiable | – | high |
| PQS-TLS-006 | Server prefers PQ when the client offers both | medium | medium |
| PQS-CERT-001/002/003 | No SHA-1/RSA<2048; PQ cert keys; no quantum-vulnerable cert valid past 2030 | high / low / medium | high / medium / medium |
| PQS-OIDC-001/002 | No `alg:none` or weak algs; no symmetric or weak keys in JWKS | critical | critical |
| PQS-OIDC-003/004 | ML-DSA ID-token signing advertised; ML-DSA key in JWKS | medium | high |
| PQS-OIDC-005 | ML-DSA-87 advertised and published | – | high |
| PQS-OIDC-006 | ML-DSA token sizes vs cookie/header limits (warn) | low | low |
| PQS-SAML-001…005 | No SHA-1; PQ signing; algorithms declared; Redirect URL size; signing-cert expiry | high…info | high…info |
| PQS-RP-001 | RP accepts ML-DSA tokens | medium | high (needs ML-DSA-87) |
| PQS-RP-002 | Header headroom on the RP path for ML-DSA-87 tokens | high | high |
| PQS-RP-003 | RP fails closed (no 5xx or dropped connections) on unknown algorithms | high | high |

## Tests

```bash
pytest -q
```

36 tests. The TLS tests start real PQ servers when Node ≥ 22.20 (OpenSSL ≥ 3.5) is present and are skipped otherwise.

## Limitations and next steps (MVP roadmap)

- **Browser SSO flows.** The RP probe is HTTP-level. Next is a Playwright harness that drives full OIDC/SAML login flows (redirects, cookies, `form_post`) against a Keycloak/authentik lab IdP with ML-DSA enabled.
- **Standards still moving.** SAML ML-DSA URIs exist only in an individual draft. JWE/ML-KEM was dropped from the JOSE draft. Composite certificates are drafts. The federal CBOM minimum elements are due around March 2027, so the CBOM profile will need updating.
- **Rule mapping** follows the opportunity brief. Every reference needs to be checked line by line against the primary documents before customers rely on it.
- **Network path matters.** Behind a TLS-intercepting proxy, results describe the proxy, not the origin. Run the scan from a vantage point that matches real clients.
- **Not a certification.** pqscan maps findings to requirements. It does not certify CNSA 2.0, FIPS or OMB compliance.

## Layout

```
pqscan/
  algorithms.py      registry: TLS groups, JOSE algs, XML-DSig URIs, X.509 OIDs → pqc/hybrid/vulnerable/weak
  probes/            tls.py (raw ClientHello), oidc.py, saml.py, x509util.py
  harness/           lab_idp.py (ML-DSA-signing test IdP), rp_probe.py (acceptance + header-limit bisection)
  rules/default.yaml policy: one check per requirement, mapped to sources
  policy.py          rule engine, profiles, CI gate
  cbom.py            CycloneDX 1.6 CBOM
  report.py          Markdown / JUnit / evidence pack with SHA-256 manifest
examples/            PQ TLS server (Node), demo relying party, demo.sh
action.yml           GitHub Action
templates/pqscan/    GitLab CI component
```

License: Apache-2.0 (intended; add a LICENSE file before publishing).
