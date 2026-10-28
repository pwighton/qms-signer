import subprocess
from datetime import datetime, timezone

from qms_signer.core import sshsig

NOW = datetime.now(timezone.utc)
PAYLOAD = b"object abc\ntype blob\n\nSignature-Version: 1\n"


def allowed(public, after="20260101000000Z", before=None, ns="git",
            principal="qms-signing-service"):
    opts = f'namespaces="{ns}",valid-after="{after}"'
    if before:
        opts += f',valid-before="{before}"'
    return f"{principal} {opts} {public}\n".encode()


def test_sign_and_verify(ssh_key):
    sig = sshsig.sign(PAYLOAD, ssh_key.path)
    check = sshsig.verify(PAYLOAD, sig, allowed(ssh_key.public), NOW)
    assert check.ok
    assert check.key_fingerprint == sshsig.fingerprint(
        ssh_key.path.with_suffix(".pub"))


def test_validity_window_is_judged_at_the_given_time(ssh_key):
    sig = sshsig.sign(PAYLOAD, ssh_key.path)
    expired = allowed(ssh_key.public, before="20260601000000Z")
    assert not sshsig.verify(PAYLOAD, sig, expired, NOW).ok
    then = datetime(2026, 5, 31, 23, 0, tzinfo=timezone.utc)
    assert sshsig.verify(PAYLOAD, sig, expired, then).ok
    early = datetime(2025, 12, 31, 23, 0, tzinfo=timezone.utc)
    assert not sshsig.verify(PAYLOAD, sig, allowed(ssh_key.public), early).ok


def test_one_byte_changed(ssh_key):
    sig = sshsig.sign(PAYLOAD, ssh_key.path)
    tampered = PAYLOAD.replace(b"abc", b"abd")
    assert not sshsig.verify(tampered, sig, allowed(ssh_key.public), NOW).ok


def test_wrong_namespace_or_principal(ssh_key):
    other_ns = subprocess.run(
        ["ssh-keygen", "-q", "-Y", "sign", "-f", str(ssh_key.path), "-n",
         "file"], input=PAYLOAD, capture_output=True, check=True).stdout
    assert not sshsig.verify(PAYLOAD, other_ns, allowed(ssh_key.public),
                             NOW).ok
    sig = sshsig.sign(PAYLOAD, ssh_key.path)
    assert not sshsig.verify(PAYLOAD, sig, allowed(ssh_key.public, ns="file"),
                             NOW).ok
    assert not sshsig.verify(PAYLOAD, sig,
                             allowed(ssh_key.public, principal="someone"),
                             NOW).ok


def test_a_key_not_in_allowed_signers(ssh_key, rogue_key):
    sig = sshsig.sign(PAYLOAD, rogue_key.path)
    assert not sshsig.verify(PAYLOAD, sig, allowed(ssh_key.public), NOW).ok
