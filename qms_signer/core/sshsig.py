"""SSH signatures, the mechanism git uses for SSH-signed tags.

Signing and verification call `ssh-keygen -Y`.  Verification takes an
explicit time (the TSA's genTime), so a key's validity window in
`allowed_signers` is judged at the moment the signature was timestamped, not
at the tagger date, which is only the service's own claim.  ssh-keygen runs
with TZ=UTC, because it reads validity dates without a `Z` suffix in local
time.
"""

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import timezone
from pathlib import Path

from .errors import ToolError

SSH_KEYGEN = os.environ.get("QMS_SSH_KEYGEN", "ssh-keygen")
PRINCIPAL = "qms-signing-service"
NAMESPACE = "git"
# The confirmer of login-system keys (core/loginkeys.py) signs under its own
# principal and namespace.  A line of allowed_signers names the namespaces
# its key may sign in, so neither key can do the other's work.
CONFIRMER_PRINCIPAL = "qms-login-confirmer"
CONFIRMER_NAMESPACE = "qms-login-key"

_GOOD = re.compile(
    r'Good "([^"]+)" signature for (\S+) with \S+ key (SHA256:\S+)')


@dataclass(frozen=True)
class SshVerification:
    ok: bool
    key_fingerprint: str | None
    detail: str


def _env():
    env = dict(os.environ)
    env["TZ"] = "UTC"
    return env


def verify_time(t):
    """ssh-keygen's -O verify-time value for an aware datetime."""
    return t.astimezone(timezone.utc).strftime("%Y%m%d%H%M%SZ")


def sign(payload, key_path, namespace=NAMESPACE):
    """Signs bytes with a private key file; returns the armored signature."""
    proc = subprocess.run(
        [SSH_KEYGEN, "-q", "-Y", "sign", "-f", str(key_path), "-n", namespace],
        input=payload, capture_output=True, env=_env())
    if proc.returncode != 0 or not proc.stdout:
        raise ToolError("ssh-keygen -Y sign: "
                        + proc.stderr.decode(errors="replace").strip())
    return proc.stdout


def verify(payload, signature, allowed_signers, at, principal=PRINCIPAL,
           namespace=NAMESPACE):
    """Checks a signature against an allowed_signers file's contents."""
    with tempfile.TemporaryDirectory(prefix="qms-ssh-") as d:
        allowed = Path(d, "allowed_signers")
        allowed.write_bytes(allowed_signers)
        sig = Path(d, "payload.sig")
        sig.write_bytes(signature)
        proc = subprocess.run(
            [SSH_KEYGEN, "-Y", "verify", "-f", str(allowed), "-I", principal,
             "-n", namespace, "-s", str(sig),
             "-O", f"verify-time={verify_time(at)}"],
            input=payload, capture_output=True, env=_env())
    out = (proc.stdout + proc.stderr).decode(errors="replace").strip()
    m = _GOOD.search(out)
    if proc.returncode == 0 and m and (m[1], m[2]) == (namespace, principal):
        return SshVerification(True, m[3], out)
    return SshVerification(False, None, out)


def allowed_signer_fingerprints(allowed_signers):
    """(principal, fingerprint, options) for each line of allowed_signers."""
    keys = []
    for line in allowed_signers.decode(errors="replace").splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        at = next((i for i, p in enumerate(parts)
                   if p.startswith(("ssh-", "ecdsa-", "sk-"))), None)
        if at is None or at + 1 >= len(parts):
            continue
        with tempfile.TemporaryDirectory(prefix="qms-ssh-") as d:
            pub = Path(d, "key.pub")
            pub.write_text(f"{parts[at]} {parts[at + 1]}\n")
            try:
                fp = fingerprint(pub)
            except ToolError:
                fp = "unreadable key"
        options = " ".join(parts[1:at])
        keys.append((parts[0], fp, options))
    return keys


def fingerprint(public_key_path):
    """SHA256 fingerprint of a public key file, as ssh-keygen prints it."""
    proc = subprocess.run([SSH_KEYGEN, "-l", "-f", str(public_key_path)],
                          capture_output=True, env=_env())
    if proc.returncode != 0:
        raise ToolError("ssh-keygen -l: "
                        + proc.stderr.decode(errors="replace").strip())
    return proc.stdout.decode().split()[1]
