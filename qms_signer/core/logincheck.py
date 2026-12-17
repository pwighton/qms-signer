"""The verifier's check of the login behind a signature made with the
institution login (OIDC or SAML).

The signing service says, in the signature record, who logged in and when.
This check does not take its word.  It reads the login system's own signed
reply from the repository (core/loginevidence.py) and requires that:
1. the reply is the one `Auth-Evidence` names, and was made for the intent
   the `Intent` line names, which lists this document, content and role;
2. the reply verifies with a key of the login system that the confirmer has
   recorded (core/loginkeys.py) for the same issuer, and that issuer is
   a login system the policy the signature names lists.  The policy and
   the address a confirmation names say what the confirmer went by, and
   are not judged: the confirmer's signature is what makes a
   confirmation, and the confirmer follows the trust chain itself;
3. the reply names the person in `Auth-Subject` and the time in
   `Auth-Time`;
4. the login was made after the signing was requested (the intent's
   `created`) and before the TSA timestamped the signature.

A reply that is in order but whose key has no confirmation yet is reported
as *unconfirmed*: the signature does not count, and will once the confirmer
has recorded the key.
"""

import hashlib
from dataclasses import dataclass, field

from . import loginevidence, loginkeys
from .errors import FormatError, ToolError
from .tagformat import format_time, parse_time

_CACHE_LIMIT = 4096
_read = {}  # confirmations read, by tag object and the files checked with
_verified = {}  # replies checked against keys; both named by their hashes


@dataclass
class LoginCheck:
    problems: list = field(default_factory=list)
    unconfirmed: bool = False  # nothing is wrong but the missing confirmation
    detail: str = ""  # what was verified, when nothing is wrong


def _remember(cache, key, value):
    if len(cache) >= _CACHE_LIMIT:
        cache.clear()
    cache[key] = value
    return value


class Keys:
    """The confirmations in a repository, read once each."""

    def __init__(self, repo, allowed_signers, tsa_roots):
        self.repo = repo
        self.allowed_signers = allowed_signers
        self.tsa_roots = tsa_roots
        self._files = hashlib.sha256(
            allowed_signers + b"\0" + tsa_roots).hexdigest()
        self._by_method = {}

    def confirmed(self, method):
        """The valid confirmations for a login method."""
        if method not in self._by_method:
            found = []
            for ref in self.repo.for_each_ref(f"{loginkeys.PREFIX}{method}/"):
                key = (ref.oid, ref.name, self._files)
                c = _read.get(key) or _remember(_read, key, loginkeys.read(
                    self.repo, ref.name, self.allowed_signers,
                    self.tsa_roots))
                if c.valid and c.record.method == method:
                    found.append(c)
            self._by_method[method] = found
        return self._by_method[method]


def _no_key(issuer):
    return (f"the login system's reply is not signed by a confirmed key of "
            f"{issuer}")


def _oidc(ev, rec, policy, keys):
    """(problems, key found, login time, detail) for an ID token."""
    token = loginkeys.parse_id_token(ev.reply)
    claims = token.claims
    issuer = claims.get("iss")
    ls = policy.login_system("oidc", issuer) if isinstance(issuer, str) \
        else None
    if ls is None:
        return [f"the policy named does not name the OIDC login system "
                f"{issuer!r}"], None, None, ""
    problems = []
    if not loginkeys.audience_ok(claims, ls.audience):
        problems.append(f"the reply was not made out to {ls.audience}")
    if claims.get("nonce") != ev.intent_id:
        problems.append("the reply's nonce is not the intent")
    if f"iss={issuer}; sub={claims.get('sub')}" != rec.auth_subject:
        problems.append("the reply names another person than Auth-Subject")
    when = claims.get("auth_time")
    if isinstance(when, bool) or not isinstance(when, (int, float)):
        problems.append("the reply does not say when the person logged in")
        when = None
    found = None
    for c in keys.confirmed("oidc"):
        r = c.record
        if r.issuer != issuer or (token.key_id and r.key_id
                                  and r.key_id != token.key_id):
            continue
        key = ("oidc", ev.reply_sha256, r.sha256)
        ok = _verified[key] if key in _verified else _remember(
            _verified, key, loginkeys.verify_id_token(token, r.key_pem))
        if ok:
            found = c
            break
    if found is None:
        problems.append(_no_key(issuer))
    return problems, found, when, f"ID token signed by {issuer}"


def _pairs(subject):
    return dict(p.partition("=")[::2] for p in subject.split("; "))


def _saml(ev, rec, policy, keys):
    from . import samlreply
    systems = [ls for ls in policy.login_systems if ls.method == "saml"
               and ls.audience == ev.request["sp_entity_id"]]
    if not systems:
        return [f"the policy named does not name a SAML login system for "
                f"{ev.request['sp_entity_id']}"], None, None, ""
    reasons = []
    for ls in systems:
        for c in keys.confirmed("saml"):
            r = c.record
            if r.issuer != ls.issuer:
                continue
            key = ("saml", ev.reply_sha256, r.sha256, ls.issuer,
                   tuple(sorted(ev.request.items())))
            wrong, reply = _verified[key] if key in _verified else _remember(
                _verified, key, samlreply.check(ev, ls.issuer, r.key_der))
            if wrong:
                reasons.append(wrong)
                continue
            problems = []
            want = _pairs(rec.auth_subject)
            if want.get("issuer") != reply.issuer:
                problems.append("the reply comes from another login system "
                                "than Auth-Subject")
            elif "attribute" in want:
                if reply.attributes.get(want["attribute"]) != [
                        want.get("value")]:
                    problems.append("the reply names another person than "
                                    "Auth-Subject")
            elif reply.name_id is None or reply.name_id != want.get("nameid"):
                problems.append("the reply names another person than "
                                "Auth-Subject")
            if reply.authn_instant is None:
                problems.append("the reply does not say when the person "
                                "logged in")
            return problems, c, reply.authn_instant, (
                f"Response signed by {reply.issuer}")
    # No confirmed certificate verifies it.  A reason that is not about the
    # signature (it answers another request, say) is a problem of its own.
    other = sorted({w for w in reasons if w in samlreply.NOT_THIS_SIGNING})
    return other + [_no_key(systems[0].issuer)], None, None, ""


def check(repo, rec, policy, gen_time, keys):
    """Checks the login behind a signature record made with OIDC or SAML,
    under the policy the record names.  `gen_time` is the TSA's time for
    the signature (None if it has none); `keys` a Keys."""
    out = LoginCheck()
    try:
        ev = loginevidence.load(repo, rec.auth_evidence.removeprefix(
            "sha256:"))
        out.problems += [f"the login evidence: {w}"
                         for w in loginevidence.covers(ev, rec)]
        if out.problems:
            return out
        if ev.method == "oidc":
            problems, found, when, what = _oidc(ev, rec, policy, keys)
        else:
            problems, found, when, what = _saml(ev, rec, policy, keys)
        created = ev.intent_record().get("created")
        if not isinstance(created, str):
            raise FormatError("the intent does not say when it was created")
        created = parse_time(created, "the intent's created")
    except (FormatError, ToolError) as e:
        out.problems.append(str(e))
        return out
    out.problems += problems
    skew = policy.max_tsa_skew_s
    if when is not None:
        if int(when) != int(rec.auth_time.timestamp()):
            out.problems.append("the reply's login time differs from "
                                "Auth-Time")
        if when < created.timestamp() - skew:
            out.problems.append(
                "the login was made before the signing was requested ("
                f"{format_time(created)})")
        if gen_time is not None and when > gen_time.timestamp() + skew:
            out.problems.append("the login was made after the signature was "
                                "timestamped")
    if found is None and out.problems == [problems[-1]] and (
            problems[-1].startswith("the login system's reply is not signed "
                                    "by a confirmed key")):
        out.unconfirmed = True
    if not out.problems:
        r = found.record
        out.detail = (
            f"{what}, verified with its key {r.sha256[:16]} (confirmed "
            f"{format_time(found.gen_time)}, tag {found.tag}); made for "
            "this signing's intent, which lists this document, content and "
            "role; names the person and the login time in the record; the "
            "login lies between the request to sign and the timestamp")
    return out
