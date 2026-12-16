"""Confirming a login-system key (the `qms-confirm` command).

The confirmer is run by the forge's administrator, on a machine the signing
service's administrator does not control, with a key of its own.  Asked
about one login reply in the QMS repository, it finds the login system the
reply claims to come from in the policy in force (following the trust chain
from the genesis pins, as `qms-verify` does), fetches the keys that login
system publishes now, and checks whether one of them verifies the reply.
If one does and has no confirmation yet, it writes one
(core/loginkeys.py), has the TSA timestamp it, signs it and pushes it.

It trusts the login system's address by its TLS certificate, and nothing
the signing service says: the reply's hash it is given only tells it where
to look.
"""

import base64
import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone

from . import __version__
from .core import loginevidence, loginkeys, sshsig, tsa
from .core.errors import FormatError, QmsError, ToolError
from .core.tagformat import build_tag_payload, format_token_message
from .core.trust import build_chain
from .core.verify import load_config

log = logging.getLogger(__name__)
MAX_FETCH = 2 * 1024 * 1024
SAML_MD = "{urn:oasis:names:tc:SAML:2.0:metadata}"
XMLDSIG = "{http://www.w3.org/2000/09/xmldsig#}"


class ConfirmError(QmsError):
    """Nothing was confirmed; the message says why."""


class NotPublished(ConfirmError):
    """The reply does not verify with any key the login system publishes."""


@dataclass
class Outcome:
    tag: str
    made: bool  # False: the key was confirmed already
    issuer: str
    key_id: str | None


def http_get(url, timeout=30):
    """Fetches a small document; ConfirmError if that fails."""
    if not url.startswith(("https://", "http://")):
        raise ConfirmError(f"not an http(s) address: {url}")
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            data = r.read(MAX_FETCH + 1)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ConfirmError(f"{url} could not be fetched: {e}") from None
    if len(data) > MAX_FETCH:
        raise ConfirmError(f"{url} is larger than expected")
    return data


def _json(fetch, url):
    try:
        doc = json.loads(fetch(url))
    except ValueError:
        raise ConfirmError(f"{url} is not JSON") from None
    if not isinstance(doc, dict):
        raise ConfirmError(f"{url} is not a JSON object")
    return doc


def _oidc_key(ev, policy, fetch):
    """(issuer, key ID, key DER, address fetched) for the published key
    that verifies an OIDC reply."""
    token = loginkeys.parse_id_token(ev.reply)
    issuer = token.claims.get("iss")
    ls = policy.login_system("oidc", issuer) if isinstance(issuer, str) \
        else None
    if ls is None:
        raise ConfirmError(f"the policy in force does not name the OIDC "
                           f"login system {issuer!r}")
    if not loginkeys.audience_ok(token.claims, ls.audience):
        raise ConfirmError("the reply was not made out to "
                           f"{ls.audience}")
    if token.claims.get("nonce") != ev.intent_id:
        raise ConfirmError("the reply's nonce is not its intent")
    meta = _json(fetch, f"{issuer}/.well-known/openid-configuration")
    if meta.get("issuer") != issuer or not isinstance(meta.get("jwks_uri"),
                                                      str):
        raise ConfirmError(f"{issuer} does not describe itself as that "
                           "issuer, or names no keys")
    source = meta["jwks_uri"]
    keys = _json(fetch, source).get("keys")
    if not isinstance(keys, list):
        raise ConfirmError(f"{source} lists no keys")
    for jwk in keys:
        if not isinstance(jwk, dict) or jwk.get("use", "sig") != "sig":
            continue
        if token.key_id and jwk.get("kid") != token.key_id:
            continue
        try:
            der = loginkeys.jwk_to_der(jwk)
        except FormatError:
            continue
        if loginkeys.verify_id_token(token,
                                     loginkeys.pem(der, "PUBLIC KEY")):
            return issuer, token.key_id, der, source
    raise NotPublished(
        f"the reply does not verify with any key {issuer} publishes now "
        f"(at {source}; the reply names key {token.key_id or 'none'})")


def saml_certificates(metadata, entity_id):
    """The signing certificates (DER) that metadata gives an identity
    provider."""
    from defusedxml import ElementTree
    try:
        root = ElementTree.fromstring(metadata)
    except Exception:  # defusedxml raises several unrelated types
        raise ConfirmError("the SAML metadata is not XML") from None
    entities = [root] if root.tag == f"{SAML_MD}EntityDescriptor" else (
        root.iter(f"{SAML_MD}EntityDescriptor"))
    found = []
    for entity in entities:
        if entity.get("entityID") != entity_id:
            continue
        for idp in entity.findall(f"{SAML_MD}IDPSSODescriptor"):
            for kd in idp.findall(f"{SAML_MD}KeyDescriptor"):
                if kd.get("use", "signing") != "signing":
                    continue
                for cert in kd.iter(f"{XMLDSIG}X509Certificate"):
                    try:
                        found.append(base64.b64decode(
                            "".join((cert.text or "").split()),
                            validate=True))
                    except ValueError:
                        continue
    return found


def _saml_key(ev, policy, fetch, xmlsec_binary):
    from .service.auth import saml
    errors = []
    for ls in policy.login_systems:
        if ls.method != "saml":
            continue
        if ev.request["sp_entity_id"] != ls.audience:
            errors.append(f"{ls.issuer}: the reply answers a request by "
                          f"{ev.request['sp_entity_id']}, not {ls.audience}")
            continue
        metadata = fetch(ls.metadata_url)
        for der in saml_certificates(metadata, ls.issuer):
            wrong = saml.check_stored(ev, ls.issuer, der, xmlsec_binary)
            if not wrong:
                return ls.issuer, None, der, ls.metadata_url
            errors.append(f"{ls.issuer}: {wrong}")
    if not errors:
        raise ConfirmError("the policy in force names no SAML login system")
    raise NotPublished("the reply does not verify with any certificate the "
                       "login system publishes now (" + "; ".join(errors)
                       + ")")


def _timestamp(urls, data):
    errors = []
    for url in urls:
        try:
            return tsa.request_token(url, data)
        except (OSError, ToolError) as e:
            errors.append(f"{url}: {e}")
    raise ConfirmError("the timestamping authority could not be reached ("
                       + "; ".join(errors or ["none given"]) + ")")


def confirm(repo, branch_ref, pins, reply_sha256, key_file, tsa_urls, *,
            push_url, tagger, fetch=http_get, xmlsec_binary=None, now=None):
    """Examines one reply and, if its key is published and not yet
    confirmed, pushes a confirmation.  Returns an Outcome; raises
    ConfirmError (NotPublished if no published key verifies the reply)."""
    trust = build_chain(repo, branch_ref, pins)
    if trust.errors:
        raise ConfirmError("the trust chain of the .qms/ files is broken: "
                           + "; ".join(trust.errors))
    config, errors = load_config(repo, trust.current)
    if config is None:
        raise ConfirmError("the .qms/ files in force are unusable: "
                           + "; ".join(errors))
    public = key_file.with_name(key_file.name + ".pub")
    fingerprint = sshsig.fingerprint(public)
    if (sshsig.CONFIRMER_PRINCIPAL, fingerprint) not in {
            (p, fp) for p, fp, _ in sshsig.allowed_signer_fingerprints(
                config.allowed_signers)}:
        raise ConfirmError("the confirmer's key is not in "
                           f".qms/allowed_signers as "
                           f"{sshsig.CONFIRMER_PRINCIPAL}")
    try:
        ev = loginevidence.load(repo, reply_sha256)
        if ev.method == "oidc":
            issuer, key_id, der, source = _oidc_key(ev, config.policy, fetch)
        else:
            issuer, key_id, der, source = _saml_key(ev, config.policy, fetch,
                                                    xmlsec_binary)
    except FormatError as e:
        raise ConfirmError(str(e)) from None
    name = loginkeys.tag_name(ev.method, loginkeys.key_sha256(der))
    ref = f"refs/tags/{name}"
    if repo.ref(ref):
        found = loginkeys.read(
            repo, ref, config.allowed_signers, config.tsa_roots,
            lambda blob: trust.allows(loginkeys.POLICY_PATH, blob))
        if found.valid:
            return Outcome(name, False, issuer, key_id)
        raise ConfirmError(f"{name} exists but does not check out ("
                           + "; ".join(found.problems) + "); only the "
                           "forge's administrator can remove it")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    record = loginkeys.format_record(loginkeys.KeyRecord(
        method=ev.method, issuer=issuer, key_id=key_id, key_der=der,
        source=source, seen_at=now, reply_sha256=reply_sha256,
        policy_blob=trust.current[loginkeys.POLICY_PATH],
        confirmer_version=__version__, confirmer_key=fingerprint))
    token = _timestamp(tsa_urls, record)
    payload = build_tag_payload(repo.write_blob(record), "blob", name, tagger,
                                now, format_token_message(token))
    oid = repo.mktag(payload + sshsig.sign(
        payload, key_file, namespace=sshsig.CONFIRMER_NAMESPACE))
    try:
        repo.run("push", "--quiet", push_url, f"{oid}:{ref}")
    except ToolError as e:
        raise ConfirmError(f"the confirmation could not be pushed: "
                           f"{str(e)[:300]}") from None
    repo.update_ref(ref, oid)
    return Outcome(name, True, issuer, key_id)
