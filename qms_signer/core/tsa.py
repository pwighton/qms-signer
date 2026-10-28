"""RFC 3161 timestamps through `openssl ts`.

The service gets a token over the bytes of each signature tag; the verifier
checks it with `openssl ts -verify -attime <genTime>`, because TSA
certificates expire and a token must stay checkable afterwards.  These are
the same commands an auditor runs by hand (VERIFY.md).
"""

import os
import re
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .errors import ToolError

OPENSSL = os.environ.get("QMS_OPENSSL", "openssl")
ACCEPTED_HASHES = ("sha256", "sha384", "sha512")

# "Oct 28 18:42:14 2026 GMT", "Oct  8 18:42:14.123 2026 GMT"
_GEN_TIME = re.compile(
    r"Time stamp: ([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))? (\d{4}) GMT")
_HASH = re.compile(r"Hash Algorithm: (\S+)")
_MONTHS = ("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec").split()


@dataclass(frozen=True)
class TokenInfo:
    gen_time: datetime
    hash_algorithm: str
    text: str


@dataclass(frozen=True)
class TokenVerification:
    ok: bool
    detail: str


def _run(args, input=None):
    proc = subprocess.run([OPENSSL, *args], input=input, capture_output=True)
    return proc.returncode, (proc.stdout + proc.stderr).decode(
        errors="replace")


def make_query(data):
    """A timestamp request for SHA-256 of `data`, asking for the TSA cert."""
    with tempfile.TemporaryDirectory(prefix="qms-tsa-") as d:
        Path(d, "data").write_bytes(data)
        code, out = _run(["ts", "-query", "-data", str(Path(d, "data")),
                          "-sha256", "-cert", "-out", str(Path(d, "q.tsq"))])
        if code != 0:
            raise ToolError(f"openssl ts -query: {out.strip()}")
        return Path(d, "q.tsq").read_bytes()


def response_to_token(response):
    """Extracts the token from a TSA response, which must be granted."""
    with tempfile.TemporaryDirectory(prefix="qms-tsa-") as d:
        Path(d, "r.tsr").write_bytes(response)
        code, text = _run(["ts", "-reply", "-in", str(Path(d, "r.tsr")),
                           "-text"])
        if code != 0 or "Status: Granted" not in text:
            raise ToolError(f"TSA did not grant the request: {text.strip()}")
        code, out = _run(["ts", "-reply", "-in", str(Path(d, "r.tsr")),
                          "-token_out", "-out", str(Path(d, "t.der"))])
        if code != 0:
            raise ToolError(f"openssl ts -reply -token_out: {out.strip()}")
        return Path(d, "t.der").read_bytes()


def request_token(url, data, timeout=30):
    """Asks the TSA at `url` to timestamp `data`; returns the token."""
    req = urllib.request.Request(
        url, data=make_query(data), method="POST",
        headers={"Content-Type": "application/timestamp-query"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return response_to_token(resp.read())


def token_info(token):
    """The token's genTime and hash algorithm, as openssl reports them."""
    with tempfile.TemporaryDirectory(prefix="qms-tsa-") as d:
        Path(d, "t.der").write_bytes(token)
        code, text = _run(["ts", "-reply", "-in", str(Path(d, "t.der")),
                           "-token_in", "-text"])
    if code != 0:
        raise ToolError(f"cannot read timestamp token: {text.strip()}")
    m = _GEN_TIME.search(text)
    h = _HASH.search(text)
    if not m or not h:
        raise ToolError("timestamp token has no time or hash algorithm")
    mon, day, hh, mm, ss, frac, year = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    gen_time = datetime(int(year), _MONTHS.index(mon) + 1, int(day), int(hh),
                        int(mm), int(ss), micro, tzinfo=timezone.utc)
    return TokenInfo(gen_time, h[1].lower(), text)


def verify_token(token, data, roots_pem, at):
    """Checks that `token` covers `data` and chains to `roots_pem` at `at`."""
    with tempfile.TemporaryDirectory(prefix="qms-tsa-") as d:
        Path(d, "t.der").write_bytes(token)
        Path(d, "data").write_bytes(data)
        Path(d, "roots.pem").write_bytes(roots_pem)
        code, out = _run(["ts", "-verify", "-in", str(Path(d, "t.der")),
                          "-token_in", "-data", str(Path(d, "data")),
                          "-CAfile", str(Path(d, "roots.pem")),
                          "-attime", str(int(at.timestamp()))])
    ok = code == 0 and "Verification: OK" in out
    return TokenVerification(ok, out.strip())
