"""The login system's signing keys, and the confirmer's record of them.

A login reply (core/loginevidence.py) proves a login only to someone who
knows the login system's key.  The service cannot be the one to say which
key that is: whoever runs it could name a key of their own.  So a second
party, the confirmer, fetches the keys the login system publishes and
records each one that verifies a reply, in a confirmation: a tag
`loginkey/<method>/<SHA-256 of the key>` on a record that ends with the key
in PEM form.  The TSA timestamps the record; the tag carries the token and
is signed with the confirmer's key, under its own SSH namespace.

For OIDC the key is a public key (SubjectPublicKeyInfo) and an ID token is
checked with openssl alone.  For SAML it is the provider's signing
certificate, and a Response is checked with pysaml2 and xmlsec1
(service/auth/saml.py), against metadata made from the certificate.
"""

import base64
import binascii
import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import sshsig, tsa
from .errors import FormatError, ToolError
from .tagformat import (check_text, format_time, parse_tag_object,
                        parse_time, parse_token_message)

OPENSSL = os.environ.get("QMS_OPENSSL", "openssl")
PREFIX = "refs/tags/loginkey/"
METHODS = ("oidc", "saml")
RECORD_KEYS = ("QMS-Login-Key", "Method", "Issuer", "Key-Id", "Key-SHA256",
               "Source", "Seen-At", "Reply", "Policy", "Confirmer")
POLICY_PATH = ".qms/policy.yaml"
NO_KEY_ID = "none"

# JWS algorithms accepted: the digest, and how openssl is told to check.
_RSA = {"RS256": "sha256", "RS384": "sha384", "RS512": "sha512"}
_PSS = {"PS256": "sha256", "PS384": "sha384", "PS512": "sha512"}
_EC = {"ES256": ("sha256", "P-256", 32), "ES384": ("sha384", "P-384", 48),
       "ES512": ("sha512", "P-521", 66)}
ALGORITHMS = (*_RSA, *_PSS, *_EC, "EdDSA")

_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CONFIRMER = re.compile(r"qms-confirm (\S+); key=(SHA256:[A-Za-z0-9+/]{43})")
_PEM = re.compile(
    rb"-----BEGIN (PUBLIC KEY|CERTIFICATE)-----\n((?:[A-Za-z0-9+/=]+\n)+)"
    rb"-----END \1-----\n")


# --- DER, just enough to write a public key ---------------------------------

def _der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + length + content


def _der_int(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return _der(0x02, raw)


def _oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        while p := p >> 7:
            chunk.append(0x80 | (p & 0x7F))
        body += bytes(reversed(chunk))
    return _der(0x06, body)


_CURVES = {"P-256": ("1.2.840.10045.3.1.7", 32),
           "P-384": ("1.3.132.0.34", 48),
           "P-521": ("1.3.132.0.35", 66)}


def b64url(text):
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise FormatError("not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise FormatError("not base64url") from None


def jwk_to_der(jwk):
    """A JSON Web Key's public part as a DER SubjectPublicKeyInfo."""
    if not isinstance(jwk, dict):
        raise FormatError("a key is not a mapping")
    kty = jwk.get("kty")
    if kty == "RSA":
        n = int.from_bytes(b64url(jwk.get("n")), "big")
        e = int.from_bytes(b64url(jwk.get("e")), "big")
        if n.bit_length() < 2048:
            raise FormatError("an RSA key shorter than 2048 bits")
        algorithm = _der(0x30, _oid("1.2.840.113549.1.1.1") + _der(0x05, b""))
        key = _der(0x30, _der_int(n) + _der_int(e))
    elif kty == "EC" and jwk.get("crv") in _CURVES:
        oid, size = _CURVES[jwk["crv"]]
        x, y = b64url(jwk.get("x")), b64url(jwk.get("y"))
        if len(x) != size or len(y) != size:
            raise FormatError("an EC key of the wrong size")
        algorithm = _der(0x30, _oid("1.2.840.10045.2.1") + _oid(oid))
        key = b"\x04" + x + y
    elif kty == "OKP" and jwk.get("crv") == "Ed25519":
        key = b64url(jwk.get("x"))
        if len(key) != 32:
            raise FormatError("an Ed25519 key of the wrong size")
        algorithm = _der(0x30, _oid("1.3.101.112"))
    else:
        raise FormatError(f"a key of an unsupported type ({kty!r})")
    return _der(0x30, algorithm + _der(0x03, b"\x00" + key))


def pem(der, label):
    """DER as PEM text, always laid out the same way."""
    body = base64.b64encode(der).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return (f"-----BEGIN {label}-----\n" + "\n".join(lines)
            + f"\n-----END {label}-----\n").encode()


def pem_to_der(data):
    """The DER inside one PEM block of a public key or certificate, and its
    label; FormatError if the text is anything else."""
    m = _PEM.fullmatch(data)
    if not m:
        raise FormatError("not one PEM public key or certificate")
    try:
        der = base64.b64decode(m[2].replace(b"\n", b""), validate=True)
    except binascii.Error:
        raise FormatError("PEM body is not base64") from None
    if pem(der, m[1].decode()) != data:
        raise FormatError("PEM is not in the standard layout")
    return der, m[1].decode()


def key_sha256(der):
    return hashlib.sha256(der).hexdigest()


def tag_name(method, sha256):
    if method not in METHODS or not _HEX64.fullmatch(sha256):
        raise FormatError("not a login key's method and SHA-256")
    return f"loginkey/{method}/{sha256}"


# --- ID tokens ---------------------------------------------------------------

@dataclass(frozen=True)
class IdToken:
    header: dict
    claims: dict
    signing_input: bytes
    signature: bytes

    @property
    def key_id(self):
        kid = self.header.get("kid")
        return kid if isinstance(kid, str) and kid else None

    @property
    def algorithm(self):
        return self.header.get("alg")


def parse_id_token(raw):
    """Splits a compact JWS without checking its signature."""
    parts = raw.split(".") if isinstance(raw, str) else []
    if len(parts) != 3:
        raise FormatError("an ID token has three parts")
    try:
        header = json.loads(b64url(parts[0]))
        claims = json.loads(b64url(parts[1]))
    except ValueError:
        raise FormatError("an ID token's header or claims are not JSON") \
            from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise FormatError("an ID token's header or claims are not mappings")
    if header.get("alg") not in ALGORITHMS:
        raise FormatError(f"algorithm {header.get('alg')!r} is not accepted")
    if "crit" in header:
        raise FormatError("an ID token with critical header parameters")
    return IdToken(header, claims, f"{parts[0]}.{parts[1]}".encode(),
                   b64url(parts[2]))


def _openssl(args, input=None):
    try:
        return subprocess.run([OPENSSL, *args], input=input,
                              capture_output=True)
    except OSError as e:
        raise ToolError(f"openssl: {e}") from None


def _key_type(key_pem):
    proc = _openssl(["pkey", "-pubin", "-noout", "-text"], input=key_pem)
    if proc.returncode != 0:
        raise FormatError("the key is not a public key openssl can read")
    text = proc.stdout.decode(errors="replace")
    if "ED25519" in text:
        return "Ed25519"
    for name, curve in (("prime256v1", "P-256"), ("secp384r1", "P-384"),
                        ("secp521r1", "P-521")):
        if name in text:
            return curve
    return "RSA" if "Modulus" in text else "other"


def verify_id_token(token, key_pem):
    """True if the token's signature verifies with the public key (PEM).
    The algorithm must suit the key's type, so a token cannot choose a
    weaker reading of the key."""
    alg, kind = token.algorithm, _key_type(key_pem)
    sig = token.signature
    with tempfile.TemporaryDirectory(prefix="qms-jwt-") as d:
        key, sigfile, data = (Path(d, n) for n in ("key.pem", "sig", "data"))
        key.write_bytes(key_pem)
        data.write_bytes(token.signing_input)
        if alg in _RSA or alg in _PSS:
            if kind != "RSA":
                return False
            digest = _RSA.get(alg) or _PSS[alg]
            args = ["dgst", f"-{digest}", "-verify", str(key)]
            if alg in _PSS:
                args += ["-sigopt", "rsa_padding_mode:pss",
                         "-sigopt", "rsa_pss_saltlen:digest",
                         "-sigopt", f"rsa_mgf1_md:{digest}"]
            sigfile.write_bytes(sig)
            args += ["-signature", str(sigfile), str(data)]
        elif alg in _EC:
            digest, curve, size = _EC[alg]
            if kind != curve or len(sig) != 2 * size:
                return False
            r = int.from_bytes(sig[:size], "big")
            s = int.from_bytes(sig[size:], "big")
            sigfile.write_bytes(_der(0x30, _der_int(r) + _der_int(s)))
            args = ["dgst", f"-{digest}", "-verify", str(key), "-signature",
                    str(sigfile), str(data)]
        elif alg == "EdDSA":
            if kind != "Ed25519":
                return False
            sigfile.write_bytes(sig)
            args = ["pkeyutl", "-verify", "-pubin", "-inkey", str(key),
                    "-rawin", "-in", str(data), "-sigfile", str(sigfile)]
        else:
            return False
        return _openssl(args).returncode == 0


def audience_ok(claims, client_id):
    """The token was made out to this client (as the service checks)."""
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if client_id not in auds:
        return False
    if len(auds) > 1 and claims.get("azp") != client_id:
        return False
    return "azp" not in claims or claims["azp"] == client_id


# --- SAML certificates -------------------------------------------------------

_METADATA = """<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity}">
<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{entity}"/>
</IDPSSODescriptor>
</EntityDescriptor>
"""


def saml_metadata(entity_id, cert_der):
    """Identity-provider metadata naming one signing certificate: what a
    Response is checked against, so that it counts only if this
    certificate signed it."""
    from xml.sax.saxutils import quoteattr
    entity = quoteattr(entity_id)[1:-1]
    return _METADATA.format(entity=entity,
                            cert=base64.b64encode(cert_der).decode())


# --- the confirmation record -------------------------------------------------

@dataclass(frozen=True)
class KeyRecord:
    method: str
    issuer: str
    key_id: str | None
    key_der: bytes
    source: str
    seen_at: datetime
    reply_sha256: str
    policy_blob: str
    confirmer_version: str
    confirmer_key: str

    @property
    def sha256(self):
        return key_sha256(self.key_der)

    @property
    def tag(self):
        return tag_name(self.method, self.sha256)

    @property
    def label(self):
        return "PUBLIC KEY" if self.method == "oidc" else "CERTIFICATE"

    @property
    def key_pem(self):
        return pem(self.key_der, self.label)


def format_record(rec):
    """The record's bytes: `Key: value` lines, a blank line, the key."""
    lines = [("QMS-Login-Key", "1"), ("Method", rec.method),
             ("Issuer", rec.issuer), ("Key-Id", rec.key_id or NO_KEY_ID),
             ("Key-SHA256", rec.sha256), ("Source", rec.source),
             ("Seen-At", format_time(rec.seen_at)),
             ("Reply", f"sha256:{rec.reply_sha256}"),
             ("Policy", f"{POLICY_PATH} {rec.policy_blob}"),
             ("Confirmer", f"qms-confirm {rec.confirmer_version}; "
                           f"key={rec.confirmer_key}")]
    data = ("".join(f"{k}: {v}\n" for k, v in lines) + "\n").encode() \
        + rec.key_pem
    parse_record(data)  # never emit what the verifier would refuse
    return data


def parse_record(data):
    """Parses and checks a record; raises FormatError on any deviation."""
    head, sep, key_pem = data.partition(b"\n\n")
    if not sep:
        raise FormatError("login key record has no key")
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        raise FormatError("login key record is not UTF-8") from None
    values = {}
    for line in text.split("\n"):
        key, sep, value = line.partition(": ")
        if not sep or key in values:
            raise FormatError(f"login key record line {line!r}")
        values[key] = check_text(value, key)
    if tuple(values) != RECORD_KEYS or values["QMS-Login-Key"] != "1":
        raise FormatError("not a login key record")
    method = values["Method"]
    if method not in METHODS:
        raise FormatError(f"login key record: method {method!r}")
    key_der, label = pem_to_der(key_pem)
    if label != ("PUBLIC KEY" if method == "oidc" else "CERTIFICATE"):
        raise FormatError("login key record: the key is of the wrong kind")
    if values["Key-SHA256"] != key_sha256(key_der):
        raise FormatError("login key record: Key-SHA256 is not the key's")
    reply = values["Reply"].removeprefix("sha256:")
    policy = values["Policy"].removeprefix(POLICY_PATH + " ")
    confirmer = _CONFIRMER.fullmatch(values["Confirmer"])
    if (not _HEX64.fullmatch(reply) or not _HEX40.fullmatch(policy)
            or not confirmer):
        raise FormatError("login key record: Reply, Policy or Confirmer")
    kid = values["Key-Id"]
    return KeyRecord(method, values["Issuer"], None if kid == NO_KEY_ID
                     else kid, key_der, values["Source"],
                     parse_time(values["Seen-At"], "Seen-At"), reply, policy,
                     confirmer[1], confirmer[2])


@dataclass
class Confirmation:
    """A `loginkey/` tag as found, with what is wrong with it, if anything."""
    tag: str
    record: KeyRecord | None = None
    gen_time: datetime | None = None
    problems: tuple = ()

    @property
    def valid(self):
        return self.record is not None and not self.problems


def read(repo, ref, allowed_signers, tsa_roots, policy_trusted=None):
    """Reads and checks a confirmation: the record, that the tag is named
    for the key in it, the TSA token, and the confirmer's signature at the
    TSA's time.  `policy_trusted`, if given, says whether a policy blob has
    been in force (the record must name one that has)."""
    name = ref.removeprefix("refs/tags/")
    problems = []
    try:
        tag = parse_tag_object(repo.run("cat-file", "tag", ref))
        data = repo.cat_blob(tag.object)
        record = parse_record(data)
    except (FormatError, ToolError) as e:
        return Confirmation(name, problems=(str(e),))
    if record.tag != name:
        problems.append("the tag is not named for the key it records")
    gen_time = None
    try:
        token = parse_token_message(tag.message)
        gen_time = tsa.token_info(token).gen_time
        if not tsa.verify_token(token, data, tsa_roots, gen_time).ok:
            problems.append("the timestamp token does not verify")
    except (FormatError, ToolError) as e:
        problems.append(str(e))
    if tag.signature is None:
        problems.append("the tag is not signed")
    elif gen_time is not None:
        v = sshsig.verify(tag.payload, tag.signature, allowed_signers,
                          gen_time, principal=sshsig.CONFIRMER_PRINCIPAL,
                          namespace=sshsig.CONFIRMER_NAMESPACE)
        if not v.ok:
            problems.append("the confirmer's signature does not verify")
        elif v.key_fingerprint != record.confirmer_key:
            problems.append("signed by another key than the record names")
    if policy_trusted is not None and not policy_trusted(record.policy_blob):
        problems.append("names a policy that has not been in force")
    return Confirmation(name, record, gen_time, tuple(problems))


def confirmed(repo, method, sha256, allowed_signers, tsa_roots,
              policy_trusted=None):
    """The valid confirmation of a key in a repository, or None."""
    ref = repo.ref(f"refs/tags/{tag_name(method, sha256)}")
    if ref is None:
        return None
    c = read(repo, ref.name, allowed_signers, tsa_roots, policy_trusted)
    return c if c.valid else None
