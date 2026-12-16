"""The login evidence object: the login system's signed reply to one forced
login, with the intent it was made for, kept in the repository.

One object is made per login and stored as a blob under the tag
`ev/<SHA-256 of the reply>`, which is what the `Auth-Evidence` line of each
signature made at that login states.  The reply and the intent are kept as
the exact text that was hashed: the reply's SHA-256 names the object, and
the intent's SHA-256 is the ID in each signature's `Intent` line and, with
OIDC, the reply's nonce.  The hashes in the signed tags therefore fix the
object's content, and it carries no signature of its own.

The object is JSON and is parsed strictly, like the signature record.  A
SAML reply can be checked only against the request it answers, so SAML
objects also state the request's ID and the service's entity ID and
assertion consumer address.  The Forgejo password method has no third-party
evidence and no object.
"""

import hashlib
import json
import re
from dataclasses import dataclass

from .errors import FormatError, ToolError

VERSION = 1
PREFIX = "refs/tags/ev/"
METHODS = ("oidc", "saml")
_REQUEST_KEYS = ("acs_url", "id", "sp_entity_id")
_HEX64 = re.compile(r"[0-9a-f]{64}")


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tag_name(reply_sha256):
    """`ev/<hash>` for the hex SHA-256 of a reply."""
    if not _HEX64.fullmatch(reply_sha256):
        raise FormatError(f"not a SHA-256: {reply_sha256!r}")
    return f"ev/{reply_sha256}"


@dataclass(frozen=True)
class LoginEvidence:
    method: str
    reply: str
    intent: str
    request: dict | None = None

    @property
    def reply_sha256(self):
        return sha256_hex(self.reply)

    @property
    def intent_id(self):
        return sha256_hex(self.intent)

    @property
    def tag(self):
        return tag_name(self.reply_sha256)

    def intent_record(self):
        """The intent as a mapping; FormatError if it is not one."""
        try:
            record = json.loads(self.intent)
        except ValueError:
            raise FormatError("login evidence: the intent is not JSON") \
                from None
        if not isinstance(record, dict):
            raise FormatError("login evidence: the intent is not a mapping")
        return record


def _check(ev):
    if ev.method not in METHODS:
        raise FormatError(f"login evidence: unknown method {ev.method!r}")
    for name in ("reply", "intent"):
        value = getattr(ev, name)
        if not isinstance(value, str) or not value:
            raise FormatError(f"login evidence: {name} is not text")
    if ev.method == "oidc":
        if ev.request is not None:
            raise FormatError("login evidence: an OIDC object has no request")
    else:
        r = ev.request
        if (not isinstance(r, dict) or tuple(sorted(r)) != _REQUEST_KEYS
                or not all(isinstance(v, str) and v for v in r.values())):
            raise FormatError("login evidence: a SAML object states the "
                              "request's id, sp_entity_id and acs_url")
    ev.intent_record()
    return ev


def build(method, reply, intent, request=None):
    """The object's bytes, for a reply and an intent as exact text."""
    ev = _check(LoginEvidence(method, reply, intent, request))
    doc = {"version": VERSION, "method": ev.method, "reply": ev.reply,
           "intent": ev.intent}
    if ev.request is not None:
        doc["request"] = dict(ev.request)
    data = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True)
            + "\n").encode()
    parse(data)  # never emit what the verifier would refuse
    return data


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise FormatError("login evidence: a key is repeated")
    return dict(pairs)


def parse(data):
    """Parses and checks an object; raises FormatError on any deviation."""
    try:
        doc = json.loads(data.decode("utf-8") if isinstance(data, bytes)
                         else data, object_pairs_hook=_no_duplicates)
    except (ValueError, UnicodeDecodeError):
        raise FormatError("login evidence: not JSON") from None
    if not isinstance(doc, dict):
        raise FormatError("login evidence: not a mapping")
    allowed = {"version", "method", "reply", "intent", "request"}
    if set(doc) - allowed or not allowed - {"request"} <= set(doc):
        raise FormatError("login evidence: unexpected or missing keys")
    if doc["version"] != VERSION or isinstance(doc["version"], bool):
        raise FormatError("login evidence: unsupported version")
    if not isinstance(doc["method"], str):
        raise FormatError("login evidence: method is not text")
    return _check(LoginEvidence(doc["method"], doc["reply"], doc["intent"],
                                doc.get("request")))


def load(repo, reply_sha256):
    """The object under `ev/<hash>` in a repository; FormatError if it is
    missing, malformed, or holds another reply than its name says."""
    name = tag_name(reply_sha256)
    try:
        data = repo.cat_blob(f"refs/tags/{name}")
    except ToolError:
        raise FormatError(f"{name} is not in the repository") from None
    ev = parse(data)
    if ev.reply_sha256 != reply_sha256:
        raise FormatError(f"{name} holds a reply with another SHA-256")
    return ev


def covers(ev, rec):
    """What is wrong, if anything, between an object and a signature
    record that names it: the method, the intent, and whether the intent
    lists the record's document, content, role and person."""
    wrong = []
    if ev.method != rec.auth_method:
        wrong.append("it is for another login method than Auth-Method")
    if ev.intent_id != rec.intent_id:
        wrong.append("its intent is not the one the Intent line names")
        return wrong
    record = ev.intent_record()
    items = record.get("items")
    if record.get("person") != rec.signer_id:
        wrong.append("its intent names another person than Signer-Id")
    if not isinstance(items, list) or not any(
            isinstance(i, dict) and (i.get("document"), i.get("blob"),
                                     i.get("role")) == (
                rec.document, rec.blob, rec.role) for i in items):
        wrong.append("its intent does not list this document, content and "
                     "role")
    return wrong
