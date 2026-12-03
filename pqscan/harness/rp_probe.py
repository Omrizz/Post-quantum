"""Relying-party probe.

Sends lab-IdP-minted tokens to a relying-party endpoint and records:
  1. which signature algorithms it accepts (RS256 baseline vs ML-DSA-44/65/87);
  2. where requests start to fail as the token grows (header-size limits in
     gateways, proxies, app servers), compared to real ML-DSA token sizes.

The RP must be configured (in staging) to trust the lab IdP's issuer/JWKS.
"""

from __future__ import annotations

import urllib.error
import urllib.request

from ..model import RpResult
from .lab_idp import LabIdP

LADDER = [2048, 4096, 6144, 8192, 12288, 16384, 24576, 32768]
SIZE_LIMIT_CODES = {400, 413, 414, 431, 494}

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _send(url: str, token: str, placement: str, timeout: float, use_proxy: bool) -> tuple[str, int | None]:
    headers = {"User-Agent": "pqscan-rp-probe/0.1"}
    if placement.startswith("cookie:"):
        headers["Cookie"] = f"{placement.split(':', 1)[1]}={token}"
    else:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener() if use_proxy else _NO_PROXY
    try:
        with opener.open(req, timeout=timeout) as r:
            return "accepted", r.status
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return "rejected", e.code
        if e.code in SIZE_LIMIT_CODES:
            return "size-limit", e.code
        if e.code >= 500:
            return "server-error", e.code
        return "other", e.code
    except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
        return f"connection-error: {getattr(e, 'reason', e)}", None


def probe_rp(url: str, idp: LabIdP, audience: str, placement: str = "bearer",
             timeout: float = 10.0, use_proxy: bool = False) -> RpResult:
    res = RpResult(target=url)
    for alg in idp.algs:
        tok = idp.mint(alg, audience)
        res.token_sizes[alg] = len(tok)
        outcome, code = _send(url, tok, placement, timeout, use_proxy)
        res.outcomes[alg] = {"outcome": outcome, "status": code, "token_bytes": len(tok)}

    baseline = next((a for a in ("RS256", "ES256") if res.outcomes.get(a, {}).get("outcome") == "accepted"), None)
    if baseline is None:
        res.errors.append("RP did not accept the RS256/ES256 baseline token: configure the RP to "
                          f"trust issuer {idp.issuer} (audience {audience!r}) before interpreting results")
        return res
    res.baseline_alg = baseline

    # Size ladder with the baseline alg: separates "alg not supported" from "token too big".
    base_len = len(idp.mint(baseline, audience))
    if placement.startswith("cookie:"):
        prefix = len("Cookie: ") + len(placement.split(":", 1)[1]) + 1
    else:
        prefix = len("Authorization: Bearer ")
    def attempt(target: int) -> tuple[int, str, int | None]:
        pad = max(0, int((target - prefix - base_len) * 3 / 4))
        tok = idp.mint(baseline, audience, pad=pad)
        outcome, code = _send(url, tok, placement, timeout, use_proxy)
        return prefix + len(tok), outcome, code

    lo = hi = None
    for target in LADDER:
        size, outcome, code = attempt(target)
        if outcome == "accepted":
            lo = size
        else:
            hi = size
            res.fail_mode = f"{outcome} (HTTP {code})" if code else outcome
            break
    # bisect between the last good and first bad size to ~128-byte precision
    while lo is not None and hi is not None and hi - lo > 128:
        size, outcome, _ = attempt((lo + hi) // 2)
        if outcome == "accepted":
            lo = max(lo, size)
        else:
            hi = min(hi, size)
    res.max_ok_header, res.min_fail_header = lo, hi
    return res
