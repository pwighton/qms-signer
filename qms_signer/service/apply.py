"""Creating the signatures (design plan, Step 5).

Up to 10 minutes may have passed since the person chose what to sign, so
everything is checked again first, under the repository lock: the pull
request is still open and its head unchanged, the .qms/ files in force are
the ones the intent named, each document's canonical form is unchanged and
signable, the person is still eligible and separation of duties still
holds, a row of each role is still unsigned, and the login is fresh.  If
anything has changed, nothing is signed.

Then, for each row: write the signature record, sign it with the service's
key, store it as a tag object on the canonical form, have the TSA timestamp
the tag, and store the token in a second tag object.  For a login by OIDC or
SAML, the login system's reply and the intent go into the repository too, as
one login evidence object under `ev/<SHA-256 of the reply>`
(core/loginevidence.py), which each record's Auth-Evidence names.  All the
tags are
pushed to Forgejo in one atomic push, by object ID; the mirror's own refs
are created only once Forgejo has them, so a refused push leaves nothing
behind.  If the push fails, Forgejo is asked whether the tags arrived,
since its reply can be lost after it took them.  Afterwards the verifier
checks the new tags, and each signature goes into the audit log.
"""

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from .. import __version__
from ..core import loginevidence, sshsig, tsa
from ..core.errors import QmsError, ToolError
from ..core.tagformat import (SignatureRecord, SigTagName, build_tag_payload,
                              format_message, format_token_message)
from ..core.verify import Verifier, assets_at
from . import audit, evidence, intents
from .auth.base import policy_login_system
from .ceremony import CannotSign, plan
from .reconcile import evaluate_pull

log = logging.getLogger(__name__)


class ApplyError(QmsError):
    """Nothing was signed; the message says why."""


class PushUnconfirmed(ApplyError):
    """The push failed and Forgejo could not say whether the tags arrived:
    the outcome is not known."""

    def __init__(self, message, tags):
        super().__init__(message)
        self.tags = tags


@dataclass
class Signed:
    document: str
    title: str
    revision: str | None
    path: str
    role: str
    meaning: str
    tag: str
    gen_time: datetime

    def to_json(self):
        return {"document": self.document, "title": self.title,
                "revision": self.revision, "path": self.path,
                "role": self.role, "meaning": self.meaning, "tag": self.tag,
                "time": self.gen_time.strftime("%Y-%m-%d %H:%M:%S UTC")}


def _utc(epoch):
    return datetime.fromtimestamp(int(epoch), timezone.utc)


def _timestamp(urls, data):
    errors = []
    for url in urls:
        try:
            return tsa.request_token(url, data)
        except (OSError, ToolError) as e:
            errors.append(f"{url}: {e}")
    raise ApplyError("the timestamping authority could not be reached ("
                     + "; ".join(errors or ["none configured"]) + ")")


def _arrived(mirror, refs):
    """After a failed push: True if Forgejo has every tag (refs: name ->
    object ID), False if it has none of them, None if it cannot tell."""
    try:
        remote = mirror.remote_tags()
    except (OSError, ToolError):
        return None
    if all(remote.get(name) == oid for name, oid in refs.items()):
        return True
    if not any(name in remote for name in refs):
        return False
    return None


def check_fresh(intent, auth, cfg, now):
    """The login lies within [intent created - skew, now + skew] and is at
    most max_auth_age_s old."""
    skew = cfg.auth.auth_skew_s
    if not (intent.created - skew <= auth["time"] <= now + skew):
        raise ApplyError("the login time is outside the signing window")
    if now - auth["time"] > cfg.auth.max_auth_age_s:
        raise ApplyError("the login is more than "
                         f"{cfg.auth.max_auth_age_s // 60} minutes old; "
                         "please sign again")


def _recheck(svc, mirror, intent, now):
    """Everything Step 5 checks again, with the repository locked.  Returns
    the pull request's state, the person, and (item, document) pairs."""
    rec = intent.record
    full, number = rec["repo"], rec["pull"]
    rc = mirror.cfg
    pr = svc.forgejo.pull(full, number)
    if pr.get("state") != "open" or (pr.get("base") or {}).get(
            "ref") != rc.branch:
        raise ApplyError("the pull request is no longer open")
    mirror.fetch_branch()
    mirror.fetch_pull(number)
    mirror.sync_tags()
    head = mirror.pull_head(number)
    if head != rec["head"]:
        raise ApplyError("the pull request changed after you chose what to "
                         "sign; please look at it again")
    state = evaluate_pull(mirror, number, head)
    if state.problems:
        raise ApplyError("; ".join(state.problems))
    blobs = state.trust.current
    if (blobs[".qms/signers.yaml"], blobs[".qms/policy.yaml"]) != (
            rec["registry"], rec["policy"]):
        raise ApplyError("the signer registry or the policy changed after "
                         "you chose what to sign; please sign again")
    config = state.config
    person = config.registry.people.get(rec["person"])
    if person is None or person.forge_user_id != intent.forge_user_id:
        raise ApplyError("you are no longer in the signer registry")
    if svc.cfg.auth.max_items_per_reauth and (
            len(rec["items"]) > svc.cfg.auth.max_items_per_reauth):
        raise ApplyError(f"one login may sign at most "
                         f"{svc.cfg.auth.max_items_per_reauth} rows")
    by_path = {d.path: d for d in state.documents}
    for item in rec["items"]:
        ds = by_path.get(item["path"])
        if ds is not None and ds.result is not None and (
                ds.result.blob != item["blob"]):
            raise ApplyError(f"{item['document']} changed after you chose "
                             "what to sign")
    try:
        chosen = plan(state, person,
                      [(i["path"], i["role"]) for i in rec["items"]],
                      _utc(now))
    except CannotSign as e:
        raise ApplyError(str(e)) from None
    pairs = [(item, ds) for item, (ds, _) in zip(rec["items"], chosen)]
    return state, person, pairs


@dataclass
class Applied:
    person: object  # the registry entry
    signed: list  # Signed
    unverified: list  # (Signed, errors): should never happen; alerted
    reply_sha256: str | None = None  # the login evidence pushed, if any
    waiting: bool = False  # the login system's key is not confirmed yet


def apply(svc, conn, intent, now=None):
    """Creates and pushes the signatures; returns an Applied."""
    now = now or time.time()
    cfg = svc.cfg
    auth = intent.auth
    check_fresh(intent, auth, cfg, now)
    if not cfg.signing.key_file:
        raise ApplyError("the service has no signing key configured")
    key = cfg.signing.key_file
    mirror = svc.mirrors[intent.record["repo"]]
    with mirror.lock():
        state, person, pairs = _recheck(svc, mirror, intent, now)
        repo = mirror.repo
        config = state.config
        fingerprint = sshsig.fingerprint(key.with_name(key.name + ".pub"))
        allowed = [fp for _, fp, _ in sshsig.allowed_signer_fingerprints(
            config.allowed_signers)]
        if fingerprint not in allowed:
            raise ApplyError("the service's key is not in "
                             ".qms/allowed_signers")
        rec_in = intent.record
        ev_data = ev_tag = None
        if auth["method"] in loginevidence.METHODS:
            if policy_login_system(cfg.auth, config.policy,
                                   auth["method"]) is None:
                raise ApplyError("the policy's login_systems does not name "
                                 "the login system you used; nothing was "
                                 "signed")
            text = intents.canonical(rec_in)
            if loginevidence.sha256_hex(text) != intent.id:
                raise ApplyError("the intent's record does not match its ID")
            try:
                ev_data, ev_tag = evidence.repository_object(
                    cfg.state_dir, text, auth)
            except (OSError, ValueError, KeyError, QmsError) as e:
                raise ApplyError("the login system's reply is not in the "
                                 f"evidence store ({e})") from None
        rc = cfg.repos[rec_in["repo"]]
        head = rec_in["head"]
        branch_commit = repo.rev_parse_commit(mirror.branch_ref)
        tree = {e.path: e for e in repo.ls_tree(head) if e.type == "blob"}
        pr_url = f"{cfg.forgejo_url}/{rc.full_name}/pulls/{rec_in['pull']}"
        made = []
        for k, (item, ds) in enumerate(pairs, 1):
            doc = ds.document
            blob = repo.write_blob(doc.canonical)
            errors = []
            assets = assets_at(repo, doc, tree, errors)
            if errors:
                raise ApplyError(f"{doc.doc_id}: {'; '.join(errors)}")
            role = config.policy.roles[item["role"]]
            signed_at = datetime.now(timezone.utc).replace(microsecond=0)
            record = SignatureRecord(
                document=doc.doc_id, title=doc.title, revision=doc.revision,
                path=doc.path, canonical_form=doc.canonical_form, blob=blob,
                content_sha256=doc.canonical_sha256, assets=assets,
                role=role.name, meaning=role.meaning,
                statement=role.statement, signer_name=person.legal_name,
                signer_email=person.email, signer_id=person.id,
                forge_username=person.forge_username,
                forge_user_id=person.forge_user_id, signed_at=signed_at,
                pull_request=pr_url, head_commit=head,
                base_commit=branch_commit,
                registry_blob=rec_in["registry"],
                policy_blob=rec_in["policy"], auth_method=auth["method"],
                auth_subject=auth["subject"],
                auth_time=_utc(auth["time"]),
                auth_evidence=auth["evidence"], intent_id=intent.id,
                batch_index=k, batch_size=len(pairs),
                service_version=__version__, service_key=fingerprint)
            name = SigTagName(doc.doc_id, blob, role.slug, person.id)
            if repo.ref(f"refs/tags/{name.sig}"):
                raise ApplyError(f"{doc.doc_id} is already signed by you as "
                                 f"{role.name}")
            payload = build_tag_payload(blob, "blob", name.sig,
                                        cfg.signing.tagger, signed_at,
                                        format_message(record))
            sig_oid = repo.mktag(payload + sshsig.sign(payload, key))
            token = _timestamp(cfg.tsa_urls, repo.cat_tag(sig_oid))
            gen_time = tsa.token_info(token).gen_time
            skew = abs((gen_time - signed_at).total_seconds())
            if skew > config.policy.max_tsa_skew_s:
                raise ApplyError(
                    f"the service's clock and the timestamping authority's "
                    f"differ by {skew:.0f} s; nothing was signed")
            ts_payload = build_tag_payload(
                sig_oid, "tag", name.ts, cfg.signing.tagger,
                datetime.now(timezone.utc), format_token_message(token))
            ts_oid = repo.mktag(ts_payload)
            made.append((name, sig_oid, ts_oid, gen_time, item, ds, assets))

        refs = {}
        if ev_tag:
            # One object per login, whichever rows it signed.
            payload = build_tag_payload(
                repo.write_blob(ev_data), "blob", ev_tag, cfg.signing.tagger,
                datetime.now(timezone.utc), "QMS-Login-Evidence: 1\n")
            refs[f"refs/tags/{ev_tag}"] = repo.mktag(payload)
        for name, sig_oid, ts_oid, *_ in made:
            refs[f"refs/tags/{name.sig}"] = sig_oid
            refs[f"refs/tags/{name.ts}"] = ts_oid
        try:
            repo.run("push", "--atomic", "--quiet", mirror.remote_url,
                     *(f"{oid}:{ref}" for ref, oid in refs.items()))
        except ToolError as e:
            arrived = _arrived(mirror, refs)
            if arrived is None:
                audit.append(conn, "push.unconfirmed", intent=intent.id,
                             tags=list(refs), error=str(e)[:500])
                raise PushUnconfirmed(
                    "the push to Forgejo failed, and Forgejo could not be "
                    "asked whether your signatures arrived.  This incident "
                    "has been reported.  If they arrived, the signing page "
                    "will show your rows as signed; if not, sign again",
                    list(refs)) from None
            if not arrived:
                audit.append(conn, "push.fail", intent=intent.id,
                             error=str(e)[:500])
                raise ApplyError("Forgejo did not accept the signatures; "
                                 "nothing was signed") from None
            log.warning("intent %s: the push reported an error, but Forgejo "
                        "has the tags: %s", intent.id[:12], e)
        for ref, oid in refs.items():
            repo.update_ref(ref, oid)

    # The service checks its own work with the verifier.
    verifier = Verifier(repo, state.trust, config)
    signed, unverified, waiting = [], [], False
    for name, sig_oid, ts_oid, gen_time, item, ds, assets in made:
        result = verifier.verify_signature(
            repo.ref(f"refs/tags/{name.sig}"), ds.document, assets)
        # A signature waiting for its login system's key to be confirmed is
        # as it should be (keyconfirm.py asks for the confirmation).
        made_ok = result.valid or result.waiting
        waiting = waiting or result.waiting
        event = "signature.created" if made_ok else "signature.unverified"
        audit.append(conn, event, tag=name.sig, document=ds.document.doc_id,
                     role=item["role"], person=person.id, intent=intent.id,
                     time=gen_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                     errors=result.errors)
        role = config.policy.roles[item["role"]]
        row = Signed(ds.document.doc_id, ds.document.title,
                     ds.document.revision, ds.path, role.name, role.meaning,
                     name.sig, gen_time)
        signed.append(row)
        if not made_ok:
            log.error("signature %s does not verify: %s", name.sig,
                      result.errors)
            unverified.append((row, result.errors))
    return Applied(person, signed, unverified,
                   ev_tag.removeprefix("ev/") if ev_tag else None, waiting)
