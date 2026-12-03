import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
import threading

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")
os.environ["no_proxy"] = os.environ["NO_PROXY"]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _node_has_pq() -> bool:
    if not shutil.which("node"):
        return False
    v = subprocess.run(["node", "-p", "process.versions.openssl"], capture_output=True, text=True).stdout.strip()
    try:
        major, minor = (int(x) for x in v.split(".")[:2])
    except ValueError:
        return False
    return (major, minor) >= (3, 5) and bool(shutil.which("openssl"))


@pytest.fixture(scope="session")
def tls_server():
    """Factory: start the Node PQ TLS example server with given groups/min version."""
    if not _node_has_pq():
        pytest.skip("needs Node built with OpenSSL >= 3.5")
    procs = []

    def start(groups: str, min_version: str = "TLSv1.3") -> str:
        port = free_port()
        p = subprocess.Popen(["node", str(ROOT / "examples/pq_tls_server.js"), "--port", str(port),
                              "--groups", groups, "--min", min_version],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
        assert _wait_port(port), "TLS test server did not start"
        return f"127.0.0.1:{port}"

    yield start
    for p in procs:
        p.terminate()


@pytest.fixture
def lab_idp():
    from pqscan.harness.lab_idp import LabIdP

    port = free_port()
    idp = LabIdP(f"http://127.0.0.1:{port}")
    srv = idp.serve("127.0.0.1", port)
    yield idp
    srv.shutdown()


@pytest.fixture
def demo_rp(lab_idp):
    """Factory: start an in-process demo RP trusting the lab IdP."""
    spec = importlib.util.spec_from_file_location("demo_rp", ROOT / "examples/demo_rp.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    servers = []

    def start(accept, max_header):
        port = free_port()
        srv = ThreadingHTTPServer(("127.0.0.1", port),
                                  mod.make_handler(f"{lab_idp.issuer}/jwks", accept, max_header, "pqscan"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{port}/api"

    yield start
    for s in servers:
        s.shutdown()


@pytest.fixture
def run_cli():
    def run(*args):
        return subprocess.run([sys.executable, "-m", "pqscan", *args], capture_output=True, text=True,
                              cwd=ROOT, env={**os.environ, "GITHUB_STEP_SUMMARY": ""})
    return run
