"""Verification of signature tags, documents, and every controlled document
at a ref (design plan, *Verifier rules*).

What is trusted comes from a TrustSet: the versions of the four `.qms/`
files the verifier may rely on.  Milestone M2 builds it from the genesis pin
and the chain of signed changes; until then it is given explicitly, or taken
from the ref's own history, which is labelled as a development mode.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime

from . import sshsig, tsa
from .docparse import (CONFIG_FILES, CONFIG_KIND, config_document,
                       parse_document)
from .errors import DocumentError, FormatError, PolicyError, ToolError
from .policy import auth_subject_matches, parse_policy, parse_registry
from .requirements import Candidate, assign, required_rows
from .tagformat import (APPROVALS_V1, DOC_ID, WHOLE_FILE, Asset, format_time,
                        parse_message, parse_sig_tag_name, parse_tag_object,
                        parse_token_message)

POLICY = ".qms/policy.yaml"
REGISTRY = ".qms/signers.yaml"
ALLOWED_SIGNERS = ".qms/allowed_signers"
TSA_ROOTS = ".qms/tsa-roots.pem"
UNCHAINED_WARNING = (
    "trust is taken from the ref's own history, not from a genesis pin and "
    "chain of signed changes; development only until milestone M2")


# --- trust ------------------------------------------------------------------

@dataclass
class TrustSet:
    mode: str  # "explicit" or "unchained-history"
    trusted: dict[str, set[str]]

    def allows(self, path, blob):
        return blob in self.trusted.get(path, set())

    @classmethod
    def from_history(cls, repo, commit):
        return cls("unchained-history",
                   {p: set(repo.path_history(commit, p))
                    for p in CONFIG_FILES})

    @classmethod
    def from_json(cls, data):
        doc = json.loads(data)
        if doc.get("version") != 1 or not isinstance(doc.get("trusted"),
                                                     dict):
            raise PolicyError("trust file: expected version 1 and 'trusted'")
        return cls("explicit", {p: set(v) for p, v in doc["trusted"].items()})

    @property
    def warning(self):
        return UNCHAINED_WARNING if self.mode == "unchained-history" else None


@dataclass
class Config:
    """The `.qms/` files at the ref being verified."""
    blobs: dict[str, str]
    policy: object
    registry: object
    allowed_signers: bytes
    tsa_roots: bytes


# --- results ----------------------------------------------------------------

@dataclass
class SignatureResult:
    tag: str
    ts_tag: str | None = None
    valid: bool = False
    errors: list[str] = field(default_factory=list)
    role: str | None = None
    person_id: str | None = None
    signer_name: str | None = None
    meaning: str | None = None
    signed_at: datetime | None = None
    gen_time: datetime | None = None
    key_fingerprint: str | None = None


@dataclass
class DocumentResult:
    path: str
    kind: str
    doc_id: str | None = None
    title: str | None = None
    revision: str | None = None
    canonical_form: str | None = None
    blob: str | None = None
    sha256: str | None = None
    errors: list[str] = field(default_factory=list)
    signatures: list[SignatureResult] = field(default_factory=list)
    rows: list = field(default_factory=list)
    excluded: list[dict] = field(default_factory=list)
    complete: bool = False


@dataclass
class RefResult:
    ref: str
    commit: str | None
    trust_mode: str
    trust_warning: str | None
    config: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    documents: list[DocumentResult] = field(default_factory=list)
    config_documents: list[DocumentResult] = field(default_factory=list)
    ok: bool = False


# --- the verifier -----------------------------------------------------------

def load_config(repo, commit, trust, tree=None):
    """Reads and checks the `.qms/` files at a commit."""
    tree = tree if tree is not None else _tree(repo, commit)
    errors = []
    blobs = {}
    for path in CONFIG_FILES:
        entry = tree.get(path)
        if entry is None:
            errors.append(f"{path} is missing")
            continue
        blobs[path] = entry.oid
        if not trust.allows(path, entry.oid):
            errors.append(f"{path} version {entry.oid[:12]} is not trusted")
    if errors:
        return None, errors, blobs
    try:
        policy = parse_policy(repo.cat_blob(blobs[POLICY]))
        registry = parse_registry(repo.cat_blob(blobs[REGISTRY]))
    except PolicyError as e:
        return None, [str(e)], blobs
    errors += [f"signers.yaml: {e}" for e in registry.check_against(policy)]
    allowed = repo.cat_blob(blobs[ALLOWED_SIGNERS])
    roots = repo.cat_blob(blobs[TSA_ROOTS])
    if not allowed.strip():
        errors.append(f"{ALLOWED_SIGNERS} is empty")
    if b"BEGIN CERTIFICATE" not in roots:
        errors.append(f"{TSA_ROOTS} holds no certificate")
    if errors:
        return None, errors, blobs
    return Config(blobs, policy, registry, allowed, roots), [], blobs


def _tree(repo, commit):
    return {e.path: e for e in repo.ls_tree(commit) if e.type == "blob"}


class Verifier:
    def __init__(self, repo, trust, config):
        self.repo = repo
        self.trust = trust
        self.config = config
        self._policies = {}
        self._registries = {}

    # Policies and registries named in records, loaded once each.

    def _load(self, cache, path, blob, parse):
        if blob not in cache:
            if not self.trust.allows(path, blob):
                cache[blob] = PolicyError(f"{path} version {blob[:12]} is "
                                          "not trusted")
            elif self.repo.object_type(blob) != "blob":
                cache[blob] = PolicyError(f"{path} version {blob[:12]} is "
                                          "not in the repository")
            else:
                try:
                    cache[blob] = parse(self.repo.cat_blob(blob))
                except PolicyError as e:
                    cache[blob] = e
        if isinstance(cache[blob], Exception):
            raise cache[blob]
        return cache[blob]

    def policy_at(self, blob):
        return self._load(self._policies, POLICY, blob, parse_policy)

    def registry_at(self, blob):
        return self._load(self._registries, REGISTRY, blob, parse_registry)

    # One signature.

    def _timestamp(self, name, sig_oid, sig_raw, errs):
        ts_ref = self.repo.ref(f"refs/tags/{name.ts}")
        if ts_ref is None or ts_ref.type != "tag":
            errs.append("no timestamp tag")
            return None
        try:
            ts = parse_tag_object(self.repo.cat_tag(ts_ref.oid))
            if (ts.tag != name.ts or ts.type != "tag"
                    or ts.object != sig_oid):
                errs.append("timestamp tag does not point at this signature")
                return None
            if ts.signature is not None:
                errs.append("timestamp tag carries an unexpected signature")
                return None
            token = parse_token_message(ts.message)
            info = tsa.token_info(token)
        except (FormatError, ToolError, UnicodeDecodeError) as e:
            errs.append(f"timestamp: {e}")
            return None
        if info.hash_algorithm not in tsa.ACCEPTED_HASHES:
            errs.append(f"timestamp uses {info.hash_algorithm}")
            return None
        check = tsa.verify_token(token, sig_raw, self.config.tsa_roots,
                                 info.gen_time)
        if not check.ok:
            errs.append("timestamp token does not verify: "
                        + check.detail.splitlines()[-1])
            return None
        return info.gen_time

    def verify_signature(self, ref, doc=None, assets=None):
        """Checks one signature tag; with `doc`, also against that file."""
        res = SignatureResult(tag=ref.name.removeprefix("refs/tags/"))
        errs = res.errors
        try:
            name = parse_sig_tag_name(ref.name)
        except FormatError as e:
            errs.append(str(e))
            return res
        res.ts_tag = name.ts
        if ref.type != "tag":
            errs.append("not an annotated tag")
            return res
        raw = self.repo.cat_tag(ref.oid)
        try:
            tag = parse_tag_object(raw)
        except (FormatError, UnicodeDecodeError) as e:
            errs.append(f"tag object: {e}")
            return res
        if tag.tag != name.sig:
            errs.append("the tag object's name differs from its ref")
        if tag.type != "blob" or tag.object != name.blob:
            errs.append("the tag does not point at the blob in its name")
        if tag.signature is None:
            errs.append("the tag is not signed")
            return res
        try:
            rec = parse_message(tag.message)
        except FormatError as e:
            errs.append(f"signature record: {e}")
            return res
        res.role, res.person_id = rec.role, rec.signer_id
        res.signer_name, res.meaning = rec.signer_name, rec.meaning
        res.signed_at = rec.signed_at
        if (rec.document, rec.blob, rec.signer_id) != (
                name.document, name.blob, name.person_id):
            errs.append("the tag name and the signature record disagree")

        gen_time = self._timestamp(name, ref.oid, raw, errs)
        res.gen_time = gen_time

        policy = registry = None
        try:
            policy = self.policy_at(rec.policy_blob)
        except PolicyError as e:
            errs.append(f"policy named in the record: {e}")
        try:
            registry = self.registry_at(rec.registry_blob)
        except PolicyError as e:
            errs.append(f"registry named in the record: {e}")
        if policy and registry:
            errs += [f"registry named in the record: {e}"
                     for e in registry.check_against(policy)]

        if gen_time:
            check = sshsig.verify(tag.payload, tag.signature,
                                  self.config.allowed_signers, gen_time)
            res.key_fingerprint = check.key_fingerprint
            if not check.ok:
                errs.append("SSH signature does not verify at TSA time: "
                            + (check.detail.splitlines() or [""])[-1])
            elif check.key_fingerprint != rec.service_key:
                errs.append(f"signed with {check.key_fingerprint}, but the "
                            f"record names {rec.service_key}")
            skew = abs((gen_time - rec.signed_at).total_seconds())
            limit = (policy or self.config.policy).max_tsa_skew_s
            if skew > limit:
                errs.append(f"TSA time and Signed-At differ by {skew:.0f} s "
                            f"(limit {limit} s)")

        kind = None
        if policy:
            role = policy.roles.get(rec.role)
            if role is None:
                errs.append(f"role {rec.role!r} is not in the policy")
            else:
                if role.slug != name.role_slug:
                    errs.append("the tag name's role differs from the record")
                if (rec.meaning, rec.statement) != (role.meaning,
                                                    role.statement):
                    errs.append("Meaning or Statement differ from the policy")
            if rec.auth_method not in policy.methods_allowed:
                errs.append(f"the policy does not allow {rec.auth_method}")
            if rec.canonical_form == WHOLE_FILE:
                if CONFIG_FILES.get(rec.path, (None,))[0] != rec.document:
                    errs.append("whole-file signatures are only for the "
                                ".qms/ files, under their fixed IDs")
                kind = CONFIG_KIND
            elif rec.path in CONFIG_FILES:
                errs.append(".qms/ files are signed as whole-file")
            else:
                try:
                    kind = policy.kind_for_path(rec.path)
                except PolicyError as e:
                    errs.append(str(e))
                if kind is None:
                    errs.append(f"{rec.path} is not a controlled document "
                                "under the policy named")
                elif not policy.doc_id_allowed(kind, rec.document):
                    errs.append(f"{rec.document} is not a valid ID for "
                                f"kind {kind}")

        if registry:
            person = registry.people.get(rec.signer_id)
            if person is None:
                errs.append(f"{rec.signer_id} is not in the registry named")
            else:
                res.signer_name = person.legal_name
                if (person.legal_name, person.email) != (rec.signer_name,
                                                         rec.signer_email):
                    errs.append("Signer differs from the registry entry")
                if (person.forge_username, person.forge_user_id) != (
                        rec.forge_username, rec.forge_user_id):
                    errs.append("Forge-Account differs from the registry")
                if gen_time and not person.valid_at(gen_time):
                    errs.append(f"{person.id} could not sign at TSA time")
                if kind and not person.holds(rec.role, kind):
                    errs.append(f"{person.id} does not hold {rec.role} for "
                                f"documents of kind {kind}")
                try:
                    if not auth_subject_matches(person, rec.auth_method,
                                                rec.auth_subject):
                        errs.append("Auth-Subject is not one of this "
                                    "person's identities")
                except PolicyError as e:
                    errs.append(str(e))

        if gen_time:
            revoked = self.config.registry.revocation(rec.signer_id, gen_time)
            if revoked:
                until = (format_time(revoked.until) if revoked.until
                         else "further notice")
                errs.append(f"{rec.signer_id} is revoked from "
                            f"{format_time(revoked.since)} until {until}: "
                            f"{revoked.reason}")

        if doc is not None:
            if rec.document != doc.doc_id:
                errs.append(f"signed as {rec.document}, but the document is "
                            f"{doc.doc_id}")
            if rec.path != doc.path:
                errs.append(f"signed as {rec.path}, found at {doc.path}")
            if rec.canonical_form != doc.canonical_form:
                errs.append("Canonical-Form differs from the document's")
            if rec.content_sha256 != doc.canonical_sha256:
                errs.append("Content-SHA256 differs from the document")
            if rec.title != doc.title:
                errs.append("Title differs from the document")
            if rec.revision != doc.revision:
                errs.append("Revision differs from the document")
            if assets is not None and rec.assets != assets:
                errs.append("Asset lines differ from the files the document "
                            "embeds")
            for reason in doc.unsignable_reasons():
                errs.append(f"this version may not be signed: {reason}")

        res.valid = not errs
        return res

    # One document.

    def _assets(self, doc, tree, errors):
        assets = []
        for path in doc.assets:
            entry = tree.get(path)
            if entry is None:
                errors.append(f"embedded file {path} is missing")
                continue
            data = self.repo.cat_blob(entry.oid)
            assets.append(Asset(path, entry.oid,
                                hashlib.sha256(data).hexdigest()))
        return assets

    def verify_document(self, doc, kind, tree):
        res = DocumentResult(path=doc.path, kind=kind, doc_id=doc.doc_id,
                             title=doc.title, revision=doc.revision,
                             canonical_form=doc.canonical_form,
                             sha256=doc.canonical_sha256)
        res.blob = self.repo.hash_blob(doc.canonical)
        assets = self._assets(doc, tree, res.errors)
        if not DOC_ID.fullmatch(doc.doc_id):
            # Never let a document ID act as a for-each-ref wildcard.
            res.errors.append(f"document ID {doc.doc_id!r} is not allowed")
            return res
        refs = self.repo.for_each_ref(
            f"refs/tags/sig/{doc.doc_id}/{res.blob}/")
        res.signatures = [self.verify_signature(r, doc, assets) for r in refs]
        table_roles = ([r.role for r in doc.rows]
                       if doc.canonical_form == APPROVALS_V1 else [])
        try:
            rows = required_rows(table_roles, kind, self.config.policy)
        except DocumentError as e:
            res.errors.append(str(e))
            return res
        cands = [Candidate(s.tag, s.role, s.person_id, s.gen_time)
                 for s in res.signatures if s.valid]
        result = assign(rows, cands, self.config.policy)
        res.rows = result.rows
        res.excluded = [{"tag": c.tag, "reason": why}
                        for c, why in result.excluded]
        res.complete = result.complete and not res.errors
        return res


def verify_ref(repo, rev, trust=None):
    """Verifies every controlled document at `rev`."""
    try:
        commit = repo.rev_parse_commit(rev)
    except ToolError as e:
        return RefResult(rev, None, trust.mode if trust else "none", None,
                         errors=[str(e)])
    if trust is None:
        trust = TrustSet.from_history(repo, commit)
    res = RefResult(rev, commit, trust.mode, trust.warning)
    tree = _tree(repo, commit)
    config, errors, blobs = load_config(repo, commit, trust, tree)
    res.config = {p: {"blob": b, "trusted": trust.allows(p, b)}
                  for p, b in blobs.items()}
    res.errors += errors
    if config is None:
        return res
    verifier = Verifier(repo, trust, config)

    seen_ids = {}
    for path in sorted(tree):
        if path in CONFIG_FILES:
            continue
        try:
            kind = config.policy.kind_for_path(path)
        except PolicyError as e:
            res.errors.append(str(e))
            continue
        if kind is None:
            continue
        if tree[path].mode == "120000":
            res.documents.append(DocumentResult(
                path, kind, errors=["a controlled document may not be a "
                                    "symbolic link"]))
            continue
        try:
            doc = parse_document(path, repo.cat_blob(tree[path].oid))
        except DocumentError as e:
            res.documents.append(DocumentResult(path, kind, errors=[str(e)]))
            continue
        result = verifier.verify_document(doc, kind, tree)
        if not config.policy.doc_id_allowed(kind, doc.doc_id):
            result.errors.append(f"{doc.doc_id} is not a valid ID for kind "
                                 f"{kind}")
            result.complete = False
        if doc.doc_id in seen_ids:
            result.errors.append(f"{seen_ids[doc.doc_id]} has the same ID")
            result.complete = False
        seen_ids[doc.doc_id] = path
        res.documents.append(result)

    # Signatures on the .qms/ files are checked and reported.  Whether a
    # version needs them depends on the trust chain, which arrives in M2, so
    # they do not yet decide the result.
    for path in CONFIG_FILES:
        doc = config_document(path, repo.cat_blob(tree[path].oid))
        res.config_documents.append(
            verifier.verify_document(doc, CONFIG_KIND, tree))

    res.ok = not res.errors and all(d.complete for d in res.documents)
    return res


def verify_tag(repo, tag_name, rev="HEAD", trust=None):
    """Checks one signature tag on its own, with the `.qms/` files at rev."""
    commit = repo.rev_parse_commit(rev)
    if trust is None:
        trust = TrustSet.from_history(repo, commit)
    config, errors, _ = load_config(repo, commit, trust)
    full = tag_name if tag_name.startswith("refs/") else f"refs/tags/{tag_name}"
    if config is None:
        return SignatureResult(tag=tag_name, errors=errors), trust
    ref = repo.ref(full)
    if ref is None:
        return SignatureResult(tag=tag_name, errors=["no such tag"]), trust
    return Verifier(repo, trust, config).verify_signature(ref), trust
