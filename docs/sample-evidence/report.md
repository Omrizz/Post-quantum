# pqscan: post-quantum readiness report

**Profile:** `baseline` · **Gate:** fail on `high` → **FAILED** · **Generated:** (demo run) · pqscan 0.1.0

| ❌ fail | ⚠️ warn | 🛑 error | ✅ pass |
|---|---|---|---|
| 10 | 3 | 0 | 18 |

Failures by severity: **high** 2, **medium** 4, **low** 4

## Findings

| | Severity | Rule | Target | Detail |
|---|---|---|---|---|
| ❌ | high | **PQS-SAML-001** No SHA-1 / weak XML signature algorithms | `tests/fixtures/saml-idp-legacy.xml [https://idp.example.test/saml]` | weak algorithms: RSA-SHA1, SHA-1 |
| ❌ | high | **PQS-TLS-004** Post-quantum (hybrid or pure ML-KEM) key exchange is negotiable | `127.0.0.1:8444` | only classical groups negotiated (x25519, secp256r1); traffic is exposed to harvest-now-decrypt-later |
| ❌ | medium | **PQS-CERT-003** No quantum-vulnerable certificate is valid beyond 2030-12-31 | `127.0.0.1:8443` | leaf 'CN=localhost' expires 2036-11-30 |
| ❌ | medium | **PQS-CERT-003** No quantum-vulnerable certificate is valid beyond 2030-12-31 | `127.0.0.1:8444` | leaf 'CN=localhost' expires 2036-11-30 |
| ❌ | medium | **PQS-RP-001** Relying party accepts ML-DSA-signed tokens | `http://127.0.0.1:9500/api/me` | accepted: none; not accepted: {'ML-DSA-44': 'rejected', 'ML-DSA-65': 'rejected', 'ML-DSA-87': 'rejected'} |
| ❌ | medium | **PQS-SAML-005** SAML signing certificates are classically sound and expire by 2030-12-31 | `tests/fixtures/saml-idp-legacy.xml [https://idp.example.test/saml]` | metadata 'CN=idp.example.test' expires 2035-01-01 |
| ❌ | low | **PQS-CERT-002** Certificate keys and signatures are post-quantum | `127.0.0.1:8443` | quantum-vulnerable: leaf EC-secp256r1/ecdsa-with-SHA256 |
| ❌ | low | **PQS-CERT-002** Certificate keys and signatures are post-quantum | `127.0.0.1:8444` | quantum-vulnerable: leaf EC-secp256r1/ecdsa-with-SHA256 |
| ❌ | low | **PQS-SAML-002** SAML signing uses a post-quantum algorithm | `tests/fixtures/saml-idp-legacy.xml [https://idp.example.test/saml]` | no PQ signing (declared: RSA-SHA256, RSA-SHA1) |
| ❌ | low | **PQS-TLS-003** TLS 1.2 is disabled | `127.0.0.1:8444` | TLS 1.2 still accepted |
| ⚠️ | high | **PQS-RP-002** Relying-party path has header headroom for ML-DSA-87 tokens | `http://127.0.0.1:9500/api/me` | limit ~8124-8213 bytes (size-limit (HTTP 431)) is within 1 KiB of the ~7905 bytes ML-DSA-87 needs; larger claim sets will break |
| ⚠️ | medium | **PQS-SAML-004** ML-DSA-signed HTTP-Redirect AuthnRequests fit URL limits | `tests/fixtures/saml-idp-legacy.xml [https://idp.example.test/saml]` | est. signed Redirect URL: RS256=1213B, ML-DSA-65=5535B, ML-DSA-87=7405B (limits: 2048B conservative, 8192B typical server) |
| ⚠️ | low | **PQS-OIDC-006** ML-DSA ID tokens fit common transport limits | `http://127.0.0.1:9400` | est. JWT bytes: RS256=1517, ES256=1261, ML-DSA-44=4407, ML-DSA-65=5592, ML-DSA-87=7350; exceeds 4096-byte cookie limit: ML-DSA-44, ML-DSA-65, ML-DSA-87 |

### Remediation and references

- **PQS-SAML-001** Sign with RSA-SHA256 or stronger now; remove SHA-1 from signing/digest methods.  
  _Refs:_ NIST SP 800-131A; SAML V2.0 Metadata Profile for Algorithm Support
- **PQS-TLS-004** Enable X25519MLKEM768 (OpenSSL >= 3.5, BoringSSL, Go >= 1.24, NGINX/Envoy builds on those) ahead of classical groups.  
  _Refs:_ EO 14412 (PQC key establishment by 2030-12-31); OMB M-26-15; NSA CSA PP-26-4956 Action 2 / RFC 10024 (hybrid); FIPS 203
- **PQS-CERT-003** Shorten validity or reissue with PQ algorithms before 2031.  
  _Refs:_ NIST IR 8547 (RSA/ECC deprecated after 2030, disallowed after 2035); CNSSP 15 (2030-12-31 phase-out)
- **PQS-RP-001** Upgrade the JOSE library / gateway to one that verifies AKP/ML-DSA keys (and add the algs to the allow-list).  
  _Refs:_ RFC 9964; NSA CSA PP-26-4956 Action 5 (vendor updates); NIST IR 8587
- **PQS-SAML-005** Rotate signing certificates; avoid long-lived RSA/ECC signing certs past 2030.  
  _Refs:_ NIST IR 8547; NIST SP 800-131A
- **PQS-CERT-002** Plan reissue from a PQ (ML-DSA) or composite CA. Public WebPKI PQ certificates are not yet broadly available; track as a roadmap item.  
  _Refs:_ NSA CSA PP-26-4956 Actions 3-4 (PQ CAs, reissue certificates); RFC 9881 (ML-DSA in X.509); EO 14412 (PQC signatures by 2031-12-31)
- **PQS-SAML-002** Track IdP vendor roadmap; SAML PQ URIs are not standardised yet. Consider migrating critical SSO to OIDC with RFC 9964.  
  _Refs:_ EO 14412 (PQC signatures by 2031-12-31); NIST IR 8587 (SAML may lag); draft ML-DSA XML Signature URIs (individual draft)
- **PQS-TLS-003** Once clients are confirmed TLS 1.3-capable, disable TLS 1.2 (it cannot carry PQ key exchange).  
  _Refs:_ NSA CSA PP-26-4956 Action 2 (move off TLS 1.2); NSA CSA PP-26-4956 Action 5 (exclusively use approved profile)
- **PQS-RP-002** Raise header limits on every hop (CDN, WAF, LB, ingress, app server) to at least 16 KiB.  
  _Refs:_ NIST IR 8587 (token size, gateways); FIPS 204 Table 2
- **PQS-SAML-004** Prefer HTTP-POST binding for signed requests; ML-DSA signatures make Redirect URLs several KB long.  
  _Refs:_ SAML 2.0 Bindings §3.4.4.1; FIPS 204 Table 2
- **PQS-OIDC-006** Do not store raw ID tokens in cookies; use server-side sessions or chunked cookies; raise proxy header limits.  
  _Refs:_ NIST IR 8587 (token size, gateways); FIPS 204 Table 2 (signature sizes)

<details><summary>18 passing checks</summary>

| Rule | Target | Detail |
|---|---|---|
| PQS-CERT-001 Certificate chain has no classically weak algorithms (SHA-1, RSA < 2048) | `127.0.0.1:8443` | no weak algorithms in chain |
| PQS-CERT-001 Certificate chain has no classically weak algorithms (SHA-1, RSA < 2048) | `127.0.0.1:8444` | no weak algorithms in chain |
| PQS-OIDC-001 No unsigned or classically weak JOSE algorithms advertised | `http://127.0.0.1:9400` | no weak JOSE algorithms advertised |
| PQS-OIDC-002 JWKS does not publish symmetric or weak keys | `http://127.0.0.1:9400` | 5 key(s), none weak |
| PQS-OIDC-003 IdP advertises ML-DSA ID-token signing (RFC 9964) | `http://127.0.0.1:9400` | PQ ID-token algs: ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| PQS-OIDC-004 JWKS publishes an ML-DSA (kty AKP) verification key | `http://127.0.0.1:9400` | ML-DSA keys: pqscan-ml-dsa-44 (ML-DSA-44), pqscan-ml-dsa-65 (ML-DSA-65), pqscan-ml-dsa-87 (ML-DSA-87) |
| PQS-RP-001 Relying party accepts ML-DSA-signed tokens | `http://127.0.0.1:9501/api/me` | accepted: ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| PQS-RP-002 Relying-party path has header headroom for ML-DSA-87 tokens | `http://127.0.0.1:9501/api/me` | limit ~16317-16405 bytes (size-limit (HTTP 431)), above the ~7905 bytes ML-DSA-87 needs |
| PQS-RP-003 Relying party fails closed (no 5xx / dropped connections) on unknown algorithms | `http://127.0.0.1:9500/api/me` | unsupported algorithms rejected cleanly |
| PQS-RP-003 Relying party fails closed (no 5xx / dropped connections) on unknown algorithms | `http://127.0.0.1:9501/api/me` | unsupported algorithms rejected cleanly |
| PQS-SAML-003 SAML metadata declares supported signing algorithms | `tests/fixtures/saml-idp-legacy.xml [https://idp.example.test/saml]` | declares: RSA-SHA256, RSA-SHA1 |
| PQS-TLS-001 TLS 1.3 is supported | `127.0.0.1:8443` | TLS 1.3 negotiated |
| PQS-TLS-001 TLS 1.3 is supported | `127.0.0.1:8444` | TLS 1.3 negotiated |
| PQS-TLS-002 TLS 1.0 / 1.1 are disabled | `127.0.0.1:8443` | TLS 1.0/1.1 refused |
| PQS-TLS-002 TLS 1.0 / 1.1 are disabled | `127.0.0.1:8444` | TLS 1.0/1.1 refused |
| PQS-TLS-003 TLS 1.2 is disabled | `127.0.0.1:8443` | TLS 1.2 refused |
| PQS-TLS-004 Post-quantum (hybrid or pure ML-KEM) key exchange is negotiable | `127.0.0.1:8443` | PQ groups negotiated: X25519MLKEM768 |
| PQS-TLS-006 Server prefers PQ key exchange when the client offers both | `127.0.0.1:8443` | offered X25519MLKEM768 + x25519; server selected X25519MLKEM768 |

</details>

## Inventory

### TLS `127.0.0.1:8443`

| Version | Accepted |
|---|---|
| TLSv1.3 | ✅ yes |
| TLSv1.2 | ❌ no |
| TLSv1.1 | ❌ no |
| TLSv1.0 | ❌ no |

| Key-exchange group | Negotiated | Detail |
|---|---|---|
| x25519 | ✅ yes | ServerHello selected 0x001d |
| secp256r1 | ❌ no | alert handshake_failure |
| secp384r1 | ❌ no | alert handshake_failure |
| X25519MLKEM768 | ✅ yes | ServerHello selected 0x11ec |
| SecP256r1MLKEM768 | ❌ no | alert handshake_failure |
| SecP384r1MLKEM1024 | ❌ no | alert handshake_failure |
| MLKEM768 | ❌ no | alert handshake_failure |
| MLKEM1024 | ❌ no | alert handshake_failure |

Offered X25519MLKEM768 + x25519 → server chose **X25519MLKEM768**.

| Cert | Subject | Key | Signature | Expires |
|---|---|---|---|---|
| leaf | CN=localhost | EC-secp256r1 (quantum-vulnerable) | ecdsa-with-SHA256 | 2036-11-30 |

### TLS `127.0.0.1:8444`

| Version | Accepted |
|---|---|
| TLSv1.3 | ✅ yes |
| TLSv1.2 | ✅ yes |
| TLSv1.1 | ❌ no |
| TLSv1.0 | ❌ no |

| Key-exchange group | Negotiated | Detail |
|---|---|---|
| x25519 | ✅ yes | ServerHello selected 0x001d |
| secp256r1 | ✅ yes | ServerHello selected 0x0017 |
| secp384r1 | ❌ no | alert handshake_failure |
| X25519MLKEM768 | ❌ no | alert handshake_failure |
| SecP256r1MLKEM768 | ❌ no | alert handshake_failure |
| SecP384r1MLKEM1024 | ❌ no | alert handshake_failure |
| MLKEM768 | ❌ no | alert handshake_failure |
| MLKEM1024 | ❌ no | alert handshake_failure |

Offered X25519MLKEM768 + x25519 → server chose **x25519**.

| Cert | Subject | Key | Signature | Expires |
|---|---|---|---|---|
| leaf | CN=localhost | EC-secp256r1 (quantum-vulnerable) | ecdsa-with-SHA256 | 2036-11-30 |

### OIDC `http://127.0.0.1:9400`

Issuer: `http://127.0.0.1:9400`

ID-token algs: `RS256`, `ES256`, `ML-DSA-44` 🟢, `ML-DSA-65` 🟢, `ML-DSA-87` 🟢

| kid | Key | Alg | Status |
|---|---|---|---|
| `pqscan-rs256` | RSA-2048 | RS256 | quantum-vulnerable |
| `pqscan-es256` | EC-P-256 | ES256 | quantum-vulnerable |
| `pqscan-ml-dsa-44` | AKP-ML-DSA-44 | ML-DSA-44 | pqc |
| `pqscan-ml-dsa-65` | AKP-ML-DSA-65 | ML-DSA-65 | pqc |
| `pqscan-ml-dsa-87` | AKP-ML-DSA-87 | ML-DSA-87 | pqc |

Estimated ID-token sizes (800-byte payload):

| Alg | JWT | Authorization header | id_token cookie |
|---|---|---|---|
| RS256 | 1517 | 1539 | 1526 |
| ES256 | 1261 | 1283 | 1270 |
| ML-DSA-44 | 4407 | 4429 | 4416 |
| ML-DSA-65 | 5592 | 5614 | 5601 |
| ML-DSA-87 | 7350 | 7372 | 7359 |

### SAML `tests/fixtures/saml-idp-legacy.xml`

- **https://idp.example.test/saml** (IdP): signing methods [RSA-SHA256, RSA-SHA1], certs [RSA-2048 → 2035-01-01]

### Relying party `http://127.0.0.1:9500/api/me`

| Token alg | Outcome | HTTP | Token bytes |
|---|---|---|---|
| RS256 | accepted | 200 | 543 |
| ES256 | accepted | 200 | 287 |
| ML-DSA-44 | rejected | 401 | 3439 |
| ML-DSA-65 | rejected | 401 | 4624 |
| ML-DSA-87 | rejected | 401 | 6382 |

Header ladder (RS256): largest accepted 8124 B; first failure 8213 B size-limit (HTTP 431)

### Relying party `http://127.0.0.1:9501/api/me`

| Token alg | Outcome | HTTP | Token bytes |
|---|---|---|---|
| RS256 | accepted | 200 | 543 |
| ES256 | accepted | 200 | 287 |
| ML-DSA-44 | accepted | 200 | 3439 |
| ML-DSA-65 | accepted | 200 | 4624 |
| ML-DSA-87 | accepted | 200 | 6382 |

Header ladder (RS256): largest accepted 16317 B; first failure 16405 B size-limit (HTTP 431)

---
_pqscan maps findings to published requirements; it does not certify compliance with CNSA 2.0, OMB M-26-15, NIST IR 8547 or any other framework. Clause references must be verified against primary sources, and a qualified reviewer should check results before they are used in an attestation._
