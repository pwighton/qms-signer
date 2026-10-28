"""A local RFC 3161 TSA for tests: `openssl ts -reply` behind http.server.

The key and certificate chain come from demo/tsa/make-demo-ca.sh, so the
tests also exercise the script the demo uses.
"""

import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_CONFIG = """\
[ tsa ]
default_tsa = tsa_config

[ tsa_config ]
serial = {dir}/serial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
"""


class LocalTsa:
    def __init__(self, workdir):
        self.dir = Path(workdir)
        subprocess.run([str(ROOT / "demo/tsa/make-demo-ca.sh"), str(self.dir)],
                       check=True, capture_output=True)
        (self.dir / "serial").write_text("01\n")
        (self.dir / "tsa.cnf").write_text(_CONFIG.format(dir=self.dir))
        self._lock = threading.Lock()
        self._server = None

    @property
    def root_pem(self):
        return (self.dir / "root.pem").read_bytes()

    @property
    def url(self):
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/api/v1/timestamp"

    def reply(self, query):
        with self._lock, tempfile.TemporaryDirectory() as d:
            Path(d, "q.tsq").write_bytes(query)
            subprocess.run(
                ["openssl", "ts", "-reply",
                 "-config", str(self.dir / "tsa.cnf"),
                 "-queryfile", str(Path(d, "q.tsq")),
                 "-signer", str(self.dir / "tsa-cert.pem"),
                 "-inkey", str(self.dir / "tsa-key.pem"),
                 "-passin", f"file:{self.dir / 'tsa-key.passwd'}",
                 "-out", str(Path(d, "r.tsr"))],
                check=True, capture_output=True)
            return Path(d, "r.tsr").read_bytes()

    def start(self):
        tsa = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                query = self.rfile.read(int(self.headers["Content-Length"]))
                body = tsa.reply(query)
                self.send_response(200)
                self.send_header("Content-Type", "application/timestamp-reply")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever,
                         daemon=True).start()
        return self

    def stop(self):
        if self._server:
            self._server.shutdown()
