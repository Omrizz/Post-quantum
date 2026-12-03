// Local TLS 1.3 test server with post-quantum hybrid key exchange.
// Needs Node built against OpenSSL >= 3.5 (Node 22.20+/24+): `node -p process.versions.openssl`
//
//   node examples/pq_tls_server.js --port 8443 --groups X25519MLKEM768:X25519 [--min TLSv1.2]
//
// Generates a throwaway self-signed certificate with `openssl` on first run.
const tls = require("tls");
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith("--") ? [...acc, [a.slice(2), arr[i + 1]]] : acc), [])
);
const port = Number(args.port || 8443);
const groups = args.groups || "X25519MLKEM768:X25519";
const minVersion = args.min || "TLSv1.3";

const dir = path.join(__dirname, ".pq_tls_server", String(port));
const key = path.join(dir, "key.pem");
const cert = path.join(dir, "cert.pem");
if (!fs.existsSync(cert)) {
  fs.mkdirSync(dir, { recursive: true });
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
    "-nodes", "-keyout", key, "-out", cert, "-days", "3650", "-subj", "/CN=localhost"], { stdio: "ignore" });
}

const server = tls.createServer({
  key: fs.readFileSync(key), cert: fs.readFileSync(cert), ecdhCurve: groups, minVersion,
}, (sock) => sock.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"));
server.listen(port, "127.0.0.1", () =>
  console.log(`PQ TLS test server on 127.0.0.1:${port} groups=${groups} min=${minVersion} openssl=${process.versions.openssl}`));
