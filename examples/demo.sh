#!/usr/bin/env bash
# End-to-end local demo: two TLS servers (PQ hybrid vs classical), a lab IdP with ML-DSA keys,
# two relying parties (legacy vs PQ-ready) and a legacy SAML IdP metadata file.
#   ./examples/demo.sh [profile]          -> evidence pack in ./pqscan-evidence
set -uo pipefail
cd "$(dirname "$0")/.."
PROFILE="${1:-baseline}"
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null; }
trap cleanup EXIT

node examples/pq_tls_server.js --port 8443 --groups X25519MLKEM768:X25519 >/dev/null & pids+=($!)
node examples/pq_tls_server.js --port 8444 --groups X25519:P-256 --min TLSv1.2 >/dev/null & pids+=($!)
python3 -m pqscan lab-idp --port 9400 --keys-dir lab-keys >/dev/null & pids+=($!)
sleep 2
python3 examples/demo_rp.py --port 9500 --accept RS256,ES256 --max-header 8192 >/dev/null & pids+=($!)
python3 examples/demo_rp.py --port 9501 --accept RS256,ES256,ML-DSA-44,ML-DSA-65,ML-DSA-87 \
  --max-header 16384 >/dev/null & pids+=($!)
sleep 1

python3 -m pqscan scan --profile "$PROFILE" --out pqscan-evidence \
  --tls 127.0.0.1:8443 --tls 127.0.0.1:8444 \
  --oidc http://127.0.0.1:9400 \
  --saml tests/fixtures/saml-idp-legacy.xml \
  --config examples/demo-rps.yml
echo "exit code: $? (2 = policy gate failed, as expected for the legacy targets)"
