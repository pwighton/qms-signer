"""The signature record, the tag objects that carry it, and their names.

The record is a list of `Key: value` lines in a fixed order (design plan,
*Evidence format*).  It is built by hand and parsed strictly: an unknown,
missing, repeated or out-of-order key, or a value with a line break, a
control or formatting character, or `-----BEGIN`, is rejected.  Git splits
the SSH signature off at the last armor line, so `-----BEGIN` in a value
could otherwise move that boundary.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .errors import FormatError

# 2: a signature made with the institution login counts only with the login
# system's reply in the repository, signed by a confirmed key
# (core/logincheck.py).  Records of version 1 are not accepted.
FORMAT_VERSION = "2"
APPROVALS_V1 = "approvals-v1"
WHOLE_FILE = "whole-file"
CANONICAL_FORMS = (APPROVALS_V1, WHOLE_FILE)
AUTH_METHODS = ("oidc", "saml", "forgejo")
REGISTRY_PATH = ".qms/signers.yaml"
POLICY_PATH = ".qms/policy.yaml"

# Message keys in the only order allowed.  Asset may repeat; Revision and
# Asset appear only for documents in the approvals-v1 form.
KEYS = (
    "Signature-Version", "Document", "Title", "Revision", "Path",
    "Canonical-Form", "Blob", "Content-SHA256", "Asset", "Role", "Meaning",
    "Statement", "Signer", "Signer-Id", "Forge-Account", "Signed-At",
    "Pull-Request", "Head-Commit", "Base-Commit", "Registry", "Policy",
    "Auth-Method", "Auth-Subject", "Auth-Time", "Auth-Evidence", "Intent",
    "Service",
)
_REPEATABLE = {"Asset"}
_OPTIONAL = {"Revision", "Asset"}

_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
DOC_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_PERSON_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
_SLUG = re.compile(r"[a-z][a-z0-9-]*")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_SIGNER = re.compile(r"(.+) <([^<>\s]+@[^<>\s]+)>")
_FORGE = re.compile(r"(\S+); id=([0-9]+)")
_ASSET = re.compile(r"(\S+) ([0-9a-f]{40}) sha256:([0-9a-f]{64})")
_INTENT = re.compile(r"([0-9a-f]{8,64}); batch=([0-9]+)/([0-9]+)")
_SERVICE = re.compile(r"qms-signer (\S+); key=(SHA256:[A-Za-z0-9+/]{43})")
# OIDC and SAML: a fingerprint of the identity provider's signed reply.  The
# Forgejo password method has no third-party evidence; it records only
# whether a two-factor code was entered.
_EVIDENCE_IDP = re.compile(r"sha256:[0-9a-f]{64}")
_EVIDENCE_FORGEJO = re.compile(r"none; otp_supplied=(yes|no)")
_URL = re.compile(r"https?://\S+")
_BAD_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}

ARMOR_BEGIN = b"-----BEGIN SSH SIGNATURE-----\n"
ARMOR_END = b"-----END SSH SIGNATURE-----\n"
TOKEN_KEY = "RFC3161-Token"


@dataclass(frozen=True)
class Asset:
    path: str
    blob: str
    sha256: str

    def line(self):
        return f"{self.path} {self.blob} sha256:{self.sha256}"


@dataclass
class SignatureRecord:
    document: str
    title: str
    path: str
    canonical_form: str
    blob: str
    content_sha256: str
    role: str
    meaning: str
    statement: str
    signer_name: str
    signer_email: str
    signer_id: str
    forge_username: str
    forge_user_id: int
    signed_at: datetime
    pull_request: str
    head_commit: str
    base_commit: str
    registry_blob: str
    policy_blob: str
    auth_method: str
    auth_subject: str
    auth_time: datetime
    auth_evidence: str
    intent_id: str
    batch_index: int
    batch_size: int
    service_version: str
    service_key: str
    revision: str | None = None
    assets: list[Asset] = field(default_factory=list)


# --- values -----------------------------------------------------------------

def check_text(value, what="value"):
    """A single line of printable text, as the format allows in any value."""
    if not isinstance(value, str) or not value:
        raise FormatError(f"{what} is empty")
    if value != value.strip():
        raise FormatError(f"{what} has leading or trailing spaces")
    if "-----BEGIN" in value:
        raise FormatError(f"{what} contains '-----BEGIN'")
    for ch in value:
        if unicodedata.category(ch) in _BAD_CATEGORIES:
            raise FormatError(
                f"{what} contains the character U+{ord(ch):04X}")
    return value


def format_time(t):
    if t.tzinfo is None:
        raise FormatError("times must be timezone-aware")
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value, what):
    if not _TIME.fullmatch(value):
        raise FormatError(f"{what} is not YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except ValueError as e:
        raise FormatError(f"{what}: {e}") from None


def _match(regex, value, what):
    m = regex.fullmatch(value)
    if not m:
        raise FormatError(f"{what} is malformed: {value!r}")
    return m


def check_repo_path(path, what="Path"):
    check_text(path, what)
    if " " in path or path.startswith("/") or "\\" in path:
        raise FormatError(f"{what} is not a repository path: {path!r}")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise FormatError(f"{what} is not a normalised path: {path!r}")
    return path


# --- the message ------------------------------------------------------------

def format_message(rec):
    """The record as message text, ending in a newline."""
    lines = [("Signature-Version", FORMAT_VERSION),
             ("Document", rec.document),
             ("Title", rec.title)]
    if rec.revision is not None:
        lines.append(("Revision", rec.revision))
    lines += [("Path", rec.path),
              ("Canonical-Form", rec.canonical_form),
              ("Blob", rec.blob),
              ("Content-SHA256", rec.content_sha256)]
    lines += [("Asset", a.line()) for a in rec.assets]
    lines += [
        ("Role", rec.role),
        ("Meaning", rec.meaning),
        ("Statement", rec.statement),
        ("Signer", f"{rec.signer_name} <{rec.signer_email}>"),
        ("Signer-Id", rec.signer_id),
        ("Forge-Account", f"{rec.forge_username}; id={rec.forge_user_id}"),
        ("Signed-At", format_time(rec.signed_at)),
        ("Pull-Request", rec.pull_request),
        ("Head-Commit", rec.head_commit),
        ("Base-Commit", rec.base_commit),
        ("Registry", f"{REGISTRY_PATH} {rec.registry_blob}"),
        ("Policy", f"{POLICY_PATH} {rec.policy_blob}"),
        ("Auth-Method", rec.auth_method),
        ("Auth-Subject", rec.auth_subject),
        ("Auth-Time", format_time(rec.auth_time)),
        ("Auth-Evidence", rec.auth_evidence),
        ("Intent", f"{rec.intent_id}; batch={rec.batch_index}/"
                   f"{rec.batch_size}"),
        ("Service", f"qms-signer {rec.service_version}; "
                    f"key={rec.service_key}"),
    ]
    text = "".join(f"{k}: {v}\n" for k, v in lines)
    parse_message(text)  # never emit what the verifier would refuse
    return text


def parse_message(text):
    """Parses and checks a record; raises FormatError on any deviation."""
    if not isinstance(text, str):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise FormatError("message is not UTF-8") from None
    if not text.endswith("\n"):
        raise FormatError("message does not end with a newline")
    pairs = []
    for i, line in enumerate(text[:-1].split("\n"), 1):
        key, sep, value = line.partition(": ")
        if not sep:
            raise FormatError(f"line {i} is not 'Key: value'")
        if key not in KEYS:
            raise FormatError(f"unknown key {key!r}")
        check_text(value, key)
        pairs.append((key, value))

    # Order, repetition and presence.
    last = -1
    seen = set()
    for key, _ in pairs:
        pos = KEYS.index(key)
        if pos < last:
            raise FormatError(f"key {key!r} is out of order")
        if key in seen and key not in _REPEATABLE:
            raise FormatError(f"key {key!r} is repeated")
        last = pos
        seen.add(key)
    missing = [k for k in KEYS if k not in seen and k not in _OPTIONAL]
    if missing:
        raise FormatError(f"missing keys: {', '.join(missing)}")

    v = {}
    assets = []
    for key, value in pairs:
        if key == "Asset":
            m = _match(_ASSET, value, "Asset")
            assets.append(Asset(check_repo_path(m[1], "Asset path"), m[2],
                                m[3]))
        else:
            v[key] = value

    version = v["Signature-Version"]
    if version != FORMAT_VERSION:
        raise FormatError(f"unsupported Signature-Version {version}")
    _match(DOC_ID, v["Document"], "Document")
    form = v["Canonical-Form"]
    if form not in CANONICAL_FORMS:
        raise FormatError(f"unknown Canonical-Form {form!r}")
    if form == APPROVALS_V1 and "Revision" not in v:
        raise FormatError("Revision is required for approvals-v1")
    if form == WHOLE_FILE and ("Revision" in v or assets):
        raise FormatError("whole-file records carry no Revision or Asset")
    if [a.path for a in assets] != sorted({a.path for a in assets}):
        raise FormatError("Asset lines are not sorted or are repeated")
    _match(_HEX40, v["Blob"], "Blob")
    _match(_HEX64, v["Content-SHA256"], "Content-SHA256")
    signer = _match(_SIGNER, v["Signer"], "Signer")
    _match(_PERSON_ID, v["Signer-Id"], "Signer-Id")
    forge = _match(_FORGE, v["Forge-Account"], "Forge-Account")
    _match(_URL, v["Pull-Request"], "Pull-Request")
    _match(_HEX40, v["Head-Commit"], "Head-Commit")
    _match(_HEX40, v["Base-Commit"], "Base-Commit")
    registry = _match(re.compile(re.escape(REGISTRY_PATH) + r" ([0-9a-f]{40})"),
                      v["Registry"], "Registry")
    policy = _match(re.compile(re.escape(POLICY_PATH) + r" ([0-9a-f]{40})"),
                    v["Policy"], "Policy")
    if v["Auth-Method"] not in AUTH_METHODS:
        raise FormatError(f"unknown Auth-Method {v['Auth-Method']!r}")
    _match(_EVIDENCE_FORGEJO if v["Auth-Method"] == "forgejo"
           else _EVIDENCE_IDP, v["Auth-Evidence"], "Auth-Evidence")
    intent = _match(_INTENT, v["Intent"], "Intent")
    k, n = int(intent[2]), int(intent[3])
    if not 1 <= k <= n:
        raise FormatError(f"Intent batch {k}/{n} is impossible")
    service = _match(_SERVICE, v["Service"], "Service")

    return SignatureRecord(
        document=v["Document"],
        title=v["Title"],
        revision=v.get("Revision"),
        path=check_repo_path(v["Path"]),
        canonical_form=form,
        blob=v["Blob"],
        content_sha256=v["Content-SHA256"],
        assets=assets,
        role=v["Role"],
        meaning=v["Meaning"],
        statement=v["Statement"],
        signer_name=signer[1],
        signer_email=signer[2],
        signer_id=v["Signer-Id"],
        forge_username=forge[1],
        forge_user_id=int(forge[2]),
        signed_at=parse_time(v["Signed-At"], "Signed-At"),
        pull_request=v["Pull-Request"],
        head_commit=v["Head-Commit"],
        base_commit=v["Base-Commit"],
        registry_blob=registry[1],
        policy_blob=policy[1],
        auth_method=v["Auth-Method"],
        auth_subject=v["Auth-Subject"],
        auth_time=parse_time(v["Auth-Time"], "Auth-Time"),
        auth_evidence=v["Auth-Evidence"],
        intent_id=intent[1],
        batch_index=k,
        batch_size=n,
        service_version=service[1],
        service_key=service[2],
    )


# --- tag names --------------------------------------------------------------

@dataclass(frozen=True)
class SigTagName:
    document: str
    blob: str
    role_slug: str
    person_id: str

    @property
    def suffix(self):
        return f"{self.document}/{self.blob}/{self.role_slug}/{self.person_id}"

    @property
    def sig(self):
        return f"sig/{self.suffix}"

    @property
    def ts(self):
        return f"ts/{self.suffix}"


def parse_sig_tag_name(name):
    """Accepts `sig/...` or `refs/tags/sig/...`."""
    short = name.removeprefix("refs/tags/")
    parts = short.split("/")
    if len(parts) != 5 or parts[0] != "sig":
        raise FormatError(f"not a signature tag name: {name!r}")
    _, doc, blob, slug, person = parts
    _match(DOC_ID, doc, "tag name document")
    _match(_HEX40, blob, "tag name blob")
    _match(_SLUG, slug, "tag name role")
    _match(_PERSON_ID, person, "tag name person")
    return SigTagName(doc, blob, slug, person)


# --- tag objects ------------------------------------------------------------

@dataclass(frozen=True)
class TagObject:
    object: str
    type: str
    tag: str
    tagger: str
    message: bytes  # the message, without any signature
    signature: bytes | None  # the armored SSH signature, if any
    payload: bytes  # what the signature covers


def build_tag_payload(object_oid, object_type, tag_name, tagger, when,
                      message):
    """The bytes of an annotated tag, before any signature is appended."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    epoch = int(when.timestamp())
    head = (f"object {object_oid}\ntype {object_type}\ntag {tag_name}\n"
            f"tagger {tagger} {epoch} +0000\n\n")
    return head.encode("utf-8") + message


def parse_tag_object(raw):
    """Splits a raw tag object; requires exactly the four standard headers."""
    head, sep, body = raw.partition(b"\n\n")
    if not sep:
        raise FormatError("tag object has no message")
    lines = head.decode("utf-8", errors="strict").split("\n")
    names = [line.split(" ", 1)[0] for line in lines]
    if names != ["object", "type", "tag", "tagger"]:
        raise FormatError(f"unexpected tag headers: {names}")
    values = [line.split(" ", 1)[1] for line in lines]
    signature = None
    message = body
    payload = raw
    at = raw.rfind(ARMOR_BEGIN)
    if at != -1:
        signature = raw[at:]
        if not signature.endswith(ARMOR_END):
            raise FormatError("SSH signature is not properly terminated")
        payload = raw[:at]
        message = payload[len(head) + 2:]
    return TagObject(values[0], values[1], values[2], values[3], message,
                     signature, payload)


def format_token_message(token):
    return f"{TOKEN_KEY}: {base64.b64encode(token).decode()}\n"


def parse_token_message(message):
    text = message.decode("utf-8") if isinstance(message, bytes) else message
    prefix = f"{TOKEN_KEY}: "
    if not (text.startswith(prefix) and text.endswith("\n")
            and text.count("\n") == 1):
        raise FormatError("timestamp tag message is not 'RFC3161-Token: ...'")
    try:
        return base64.b64decode(text[len(prefix):-1], validate=True)
    except binascii.Error:
        raise FormatError("timestamp token is not valid base64") from None
