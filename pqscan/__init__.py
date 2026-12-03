"""pqscan - post-quantum readiness scanner for identity (OIDC/JWT/SAML) and TLS.

pqscan is a *testing and evidence* tool. It never implements cryptographic
primitives itself; it relies on vetted libraries (pyca/cryptography backed by
OpenSSL) and only classifies, probes and reports.
"""

__version__ = "0.1.0"
