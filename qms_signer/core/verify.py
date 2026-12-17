"""Verification of signature tags, documents, and every controlled document
at a ref (design plan, *Verifier rules*).

Which versions of the `.qms/` files to believe comes from a TrustSet (see
trust.py): normally the chain of signed changes from the genesis pins.  The
registry, policy, keys and TSA roots used are the versions in force at the
end of that chain, which may differ from the files at the ref if an
unsigned change was merged; that difference is reported as an error.

Each signature records named checks, each passed, failed or not checked, so
the signature report can show every check, not only the failures.
"""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from . import logincheck, sshsig, tablefill, tsa
from .docparse import (CONFIG_FILES, CONFIG_KIND, config_document,
                       parse_document)
from .errors import DocumentError, FormatError, PolicyError, ToolError
from .policy import auth_subject_matches, parse_policy, parse_registry
from .requirements import Candidate, assign, required_rows
from .tagformat import (APPROVALS_V1, DOC_ID, WHOLE_FILE, Asset, format_time,
                        parse_message, parse_sig_tag_name, parse_tag_object,
                        parse_token_message)
from .trust import TrustSet

POLICY = ".qms/policy.yaml"
REGISTRY = ".qms/signers.yaml"
ALLOWED_SIGNERS = ".qms/allowed_signers"
TSA_ROOTS = ".qms/tsa-roots.pem"

# The checks made on every signature, in the order the report lists them.
CHECKS = (
    "format",  # tag object, record format, tag name agrees with record
    "timestamp",  # timestamp tag and RFC 3161 token, at TSA time
    "service signature",  # SSH signature, by the key the record names
    "clock skew",  # TSA time against the service's Signed-At
    "trusted configuration",  # registry and policy named are trusted
    "role and meaning",  # role, meaning, statement, method, kind, ID
    "signer eligible",  # registry entry, valid at TSA time, role, identity
    "login",  # the login system's signed reply, by a confirmed key
    "not revoked",  # the current registry's revocations
    "content",  # path, form, SHA-256, title, revision, assets, signable
)


@dataclass
class Config:
    """The `.qms/` files in force."""
    blobs: dict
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
    checks: list[dict] = field(default_factory=list)
    role: str | None = None
    person_id: str | None = None
    signer_name: str | None = None
    meaning: str | None = None
    signed_at: datetime | None = None
    gen_time: datetime | None = None
    key_fingerprint: str | None = None
    record: object = None  # the parsed SignatureRecord
    login: str | None = None  # what the login check verified
    # The login check lacks only the confirmation of the login system's
    # key; if nothing else is wrong, the signature counts once it exists.
    login_unconfirmed: bool = False

    @property
    def waiting(self):
        """Not valid yet, and only for want of that confirmation."""
        return (not self.valid and self.login_unconfirmed
                and len(self.errors) == 1)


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
    signed: bool = False  # every required row has a valid signature
    table_checked: bool = False
    table_errors: list[str] = field(default_factory=list)
    expected: list = field(default_factory=list)  # what each row must show
    complete: bool = False
    history: list[dict] = field(default_factory=list)


@dataclass
class RefResult:
    ref: str
    commit: str | None
    trust_mode: str
    trust_warning: str | None
    genesis_commit: str | None = None
    config: dict = field(default_factory=dict)
    trust_events: list = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    documents: list[DocumentResult] = field(default_factory=list)
    config_documents: list[DocumentResult] = field(default_factory=list)
    ok: bool = False


# --- configuration ----------------------------------------------------------

def load_config(repo, blobs):
    """Reads and checks the four `.qms/` files at the given blob IDs."""
    missing = [p for p in CONFIG_FILES if not blobs.get(p)]
    if missing:
        return None, [f"{p} is missing" for p in missing]
    try:
        policy = parse_policy(repo.cat_blob(blobs[POLICY]))
        registry = parse_registry(repo.cat_blob(blobs[REGISTRY]))
    except (PolicyError, ToolError) as e:
        return None, [str(e)]
    errors = [f"signers.yaml: {e}" for e in registry.check_against(policy)]
    allowed = repo.cat_blob(blobs[ALLOWED_SIGNERS])
    roots = repo.cat_blob(blobs[TSA_ROOTS])
    if not allowed.strip():
        errors.append(f"{ALLOWED_SIGNERS} is empty")
    if b"BEGIN CERTIFICATE" not in roots:
        errors.append(f"{TSA_ROOTS} holds no certificate")
    if errors:
        return None, errors
    return Config(dict(blobs), policy, registry, allowed, roots), []


def assets_at(repo, doc, tree, errors):
    """The Asset lines for the files a document embeds, from `tree` (path ->
    entry); a missing file is added to `errors`."""
    assets = []
    for path in doc.assets:
        entry = tree.get(path)
        if entry is None:
            errors.append(f"embedded file {path} is missing")
            continue
        data = repo.cat_blob(entry.oid)
        assets.append(Asset(path, entry.oid,
                            hashlib.sha256(data).hexdigest()))
    return assets


def _tree(repo, commit):
    return {e.path: e for e in repo.ls_tree(commit) if e.type == "blob"}


# --- the verifier -----------------------------------------------------------

class Verifier:
    def __init__(self, repo, trust, config):
        self.repo = repo
        self.trust = trust
        self.config = config
        self._policies = {}
        self._registries = {}
        self.login_keys = logincheck.Keys(repo, config.allowed_signers,
                                          config.tsa_roots)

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

    def _timestamp(self, name, sig_oid, sig_raw, fail):
        ts_ref = self.repo.ref(f"refs/tags/{name.ts}")
        if ts_ref is None or ts_ref.type != "tag":
            fail("timestamp", "no timestamp tag")
            return None
        try:
            ts = parse_tag_object(self.repo.cat_tag(ts_ref.oid))
            if (ts.tag != name.ts or ts.type != "tag"
                    or ts.object != sig_oid):
                fail("timestamp",
                     "timestamp tag does not point at this signature")
                return None
            if ts.signature is not None:
                fail("timestamp",
                     "timestamp tag carries an unexpected signature")
                return None
            token = parse_token_message(ts.message)
            info = tsa.token_info(token)
        except (FormatError, ToolError, UnicodeDecodeError) as e:
            fail("timestamp", f"timestamp: {e}")
            return None
        if info.hash_algorithm not in tsa.ACCEPTED_HASHES:
            fail("timestamp", f"timestamp uses {info.hash_algorithm}")
            return None
        check = tsa.verify_token(token, sig_raw, self.config.tsa_roots,
                                 info.gen_time)
        if not check.ok:
            fail("timestamp", "timestamp token does not verify: "
                 + check.detail.splitlines()[-1])
            return None
        return info.gen_time

    def verify_signature(self, ref, doc=None, assets=None):
        """Checks one signature tag; with `doc`, also against that file.

        `assets` is the list of Asset lines the document's embedded files
        give at the ref; None skips that comparison (earlier versions).
        """
        res = SignatureResult(tag=ref.name.removeprefix("refs/tags/"))
        failed = {}
        ran = set()
        notes = {}
        optional = set()

        def fail(check, message):
            ran.add(check)
            failed.setdefault(check, []).append(message)
            res.errors.append(message)

        def finish():
            required = [c for c in CHECKS if c not in optional
                        and (c != "content" or doc is not None)]
            for c in CHECKS:
                status = ("fail" if c in failed else
                          "pass" if c in ran else "not checked")
                res.checks.append({
                    "check": c, "result": status,
                    "details": failed.get(c, notes.get(c, []))})
            res.valid = not failed and all(c in ran for c in required)
            return res

        ran.add("format")
        try:
            name = parse_sig_tag_name(ref.name)
        except FormatError as e:
            fail("format", str(e))
            return finish()
        res.ts_tag = name.ts
        if ref.type != "tag":
            fail("format", "not an annotated tag")
            return finish()
        raw = self.repo.cat_tag(ref.oid)
        try:
            tag = parse_tag_object(raw)
        except (FormatError, UnicodeDecodeError) as e:
            fail("format", f"tag object: {e}")
            return finish()
        if tag.tag != name.sig:
            fail("format", "the tag object's name differs from its ref")
        if tag.type != "blob" or tag.object != name.blob:
            fail("format", "the tag does not point at the blob in its name")
        if tag.signature is None:
            fail("format", "the tag is not signed")
            return finish()
        try:
            rec = parse_message(tag.message)
        except FormatError as e:
            fail("format", f"signature record: {e}")
            return finish()
        res.record = rec
        res.role, res.person_id = rec.role, rec.signer_id
        res.signer_name, res.meaning = rec.signer_name, rec.meaning
        res.signed_at = rec.signed_at
        if (rec.document, rec.blob, rec.signer_id) != (
                name.document, name.blob, name.person_id):
            fail("format", "the tag name and the signature record disagree")

        ran.add("timestamp")
        gen_time = self._timestamp(name, ref.oid, raw, fail)
        res.gen_time = gen_time

        ran.add("trusted configuration")
        policy = registry = None
        try:
            policy = self.policy_at(rec.policy_blob)
        except PolicyError as e:
            fail("trusted configuration", f"policy named in the record: {e}")
        try:
            registry = self.registry_at(rec.registry_blob)
        except PolicyError as e:
            fail("trusted configuration",
                 f"registry named in the record: {e}")
        if policy and registry:
            for e in registry.check_against(policy):
                fail("trusted configuration",
                     f"registry named in the record: {e}")

        if gen_time:
            ran.add("service signature")
            check = sshsig.verify(tag.payload, tag.signature,
                                  self.config.allowed_signers, gen_time)
            res.key_fingerprint = check.key_fingerprint
            if not check.ok:
                fail("service signature",
                     "SSH signature does not verify at TSA time: "
                     + (check.detail.splitlines() or [""])[-1])
            elif check.key_fingerprint != rec.service_key:
                fail("service signature",
                     f"signed with {check.key_fingerprint}, but the record "
                     f"names {rec.service_key}")
            ran.add("clock skew")
            skew = abs((gen_time - rec.signed_at).total_seconds())
            limit = (policy or self.config.policy).max_tsa_skew_s
            if skew > limit:
                fail("clock skew", f"TSA time and Signed-At differ by "
                     f"{skew:.0f} s (limit {limit} s)")

        kind = None
        if policy:
            ran.add("role and meaning")
            role = policy.roles.get(rec.role)
            if role is None:
                fail("role and meaning",
                     f"role {rec.role!r} is not in the policy")
            else:
                if role.slug != name.role_slug:
                    fail("role and meaning",
                         "the tag name's role differs from the record")
                if (rec.meaning, rec.statement) != (role.meaning,
                                                    role.statement):
                    fail("role and meaning",
                         "Meaning or Statement differ from the policy")
            if rec.auth_method not in policy.methods_allowed:
                fail("role and meaning",
                     f"the policy does not allow {rec.auth_method}")
            if rec.canonical_form == WHOLE_FILE:
                if CONFIG_FILES.get(rec.path, (None,))[0] != rec.document:
                    fail("role and meaning", "whole-file signatures are only "
                         "for the .qms/ files, under their fixed IDs")
                kind = CONFIG_KIND
            elif rec.path in CONFIG_FILES:
                fail("role and meaning", ".qms/ files are signed as "
                     "whole-file")
            else:
                try:
                    kind = policy.kind_for_path(rec.path)
                except PolicyError as e:
                    fail("role and meaning", str(e))
                if kind is None:
                    fail("role and meaning", f"{rec.path} is not a "
                         "controlled document under the policy named")
                elif not policy.doc_id_allowed(kind, rec.document):
                    fail("role and meaning",
                         f"{rec.document} is not a valid ID for kind {kind}")

        if registry:
            ran.add("signer eligible")
            person = registry.people.get(rec.signer_id)
            if person is None:
                fail("signer eligible",
                     f"{rec.signer_id} is not in the registry named")
            else:
                res.signer_name = person.legal_name
                if (person.legal_name, person.email) != (rec.signer_name,
                                                         rec.signer_email):
                    fail("signer eligible",
                         "Signer differs from the registry entry")
                if (person.forge_username, person.forge_user_id) != (
                        rec.forge_username, rec.forge_user_id):
                    fail("signer eligible",
                         "Forge-Account differs from the registry")
                if gen_time and not person.valid_at(gen_time):
                    fail("signer eligible",
                         f"{person.id} could not sign at TSA time")
                if kind and not person.holds(rec.role, kind):
                    fail("signer eligible", f"{person.id} does not hold "
                         f"{rec.role} for documents of kind {kind}")
                try:
                    if not auth_subject_matches(person, rec.auth_method,
                                                rec.auth_subject):
                        fail("signer eligible", "Auth-Subject is not one of "
                             "this person's identities")
                except PolicyError as e:
                    fail("signer eligible", str(e))

        if rec.auth_method == "forgejo":
            optional.add("login")
            notes["login"] = ["Forgejo password: there is no login system's "
                              "reply to check"]
        elif policy:
            ran.add("login")
            login = logincheck.check(self.repo, rec, policy, gen_time,
                                     self.login_keys)
            for problem in login.problems:
                fail("login", problem)
            res.login = login.detail or None
            res.login_unconfirmed = login.unconfirmed

        if gen_time:
            ran.add("not revoked")
            revoked = self.config.registry.revocation(rec.signer_id, gen_time)
            if revoked:
                until = (format_time(revoked.until) if revoked.until
                         else "further notice")
                fail("not revoked", f"{rec.signer_id} is revoked from "
                     f"{format_time(revoked.since)} until {until}: "
                     f"{revoked.reason}")

        if doc is not None:
            ran.add("content")
            if rec.document != doc.doc_id:
                fail("content", f"signed as {rec.document}, but the "
                     f"document is {doc.doc_id}")
            if rec.path != doc.path:
                fail("content", f"signed as {rec.path}, found at {doc.path}")
            if rec.canonical_form != doc.canonical_form:
                fail("content", "Canonical-Form differs from the document's")
            if rec.content_sha256 != doc.canonical_sha256:
                fail("content", "Content-SHA256 differs from the document")
            if rec.title != doc.title:
                fail("content", "Title differs from the document")
            if rec.revision != doc.revision:
                fail("content", "Revision differs from the document")
            if assets is not None and rec.assets != assets:
                fail("content", "Asset lines differ from the files the "
                     "document embeds")
            for reason in doc.unsignable_reasons():
                fail("content", f"this version may not be signed: {reason}")

        return finish()

    # One document.

    def _assets(self, doc, tree, errors):
        return assets_at(self.repo, doc, tree, errors)

    def verify_document(self, doc, kind, tree, check_table=True):
        """Checks a document's signatures and, if asked, its table.

        On a pull request still collecting signatures the table is not
        checked; on one ready to merge, and on `main`, it is.
        """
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
        if doc.canonical_form == APPROVALS_V1:
            for row in rows:
                if row.source == "policy":
                    res.errors.append(f"the Approvals table has no row for "
                                      f"the {row.role} the policy requires")
        cands = [Candidate(s.tag, s.role, s.person_id, s.gen_time)
                 for s in res.signatures if s.valid]
        result = assign(rows, cands, self.config.policy)
        res.rows = result.rows
        res.excluded = [{"tag": c.tag, "reason": why}
                        for c, why in result.excluded]
        res.signed = result.complete
        if doc.canonical_form == APPROVALS_V1:
            by_tag = {s.tag: s for s in res.signatures}
            res.expected = tablefill.expected_rows(doc, rows, by_tag)
            if check_table:
                res.table_checked = True
                res.table_errors = tablefill.check_table(doc, res.expected)
        res.complete = res.signed and not res.errors and not res.table_errors
        return res

    def history(self, doc, current_blob):
        """Signatures on earlier versions of the document, oldest first.

        They no longer count for the current content; the report shows
        them with --history.
        """
        groups = {}
        for ref in self.repo.for_each_ref(f"refs/tags/sig/{doc.doc_id}/"):
            blob = ref.name.split("/")[4]
            if blob == current_blob:
                continue
            old = None
            if self.repo.object_type(blob) == "blob":
                try:
                    content = self.repo.cat_blob(blob)
                    old = (config_document(doc.path, content)
                           if doc.canonical_form == WHOLE_FILE
                           else parse_document(doc.path, content))
                except DocumentError:
                    old = None
            groups.setdefault(blob, []).append(
                self.verify_signature(ref, old, assets=None))
        versions = []
        for blob, sigs in groups.items():
            times = [s.gen_time for s in sigs if s.gen_time]
            revision = next((s.record.revision for s in sigs if s.record),
                            None)
            versions.append({"blob": blob, "revision": revision,
                             "first_signed": min(times) if times else None,
                             "signatures": sigs})
        versions.sort(key=lambda v: (v["first_signed"] is None,
                                     v["first_signed"] or 0))
        return versions


def verify_ref(repo, rev, trust, check_tables=True, history=False):
    """Verifies every controlled document at `rev`."""
    res = RefResult(rev, None, trust.mode, trust.warning,
                    genesis_commit=trust.genesis_commit,
                    trust_events=trust.events)
    try:
        res.commit = repo.rev_parse_commit(rev)
    except ToolError as e:
        res.errors.append(str(e))
        return res
    if trust.errors:
        res.errors += trust.errors
        return res
    tree = _tree(repo, res.commit)
    config, errors = load_config(repo, trust.current)
    res.errors += errors
    for path in CONFIG_FILES:
        at_ref = tree[path].oid if path in tree else None
        res.config[path] = {"in_force": trust.current.get(path),
                            "at_ref": at_ref}
        if at_ref != trust.current.get(path):
            res.errors.append(
                f"{path} at this commit ({(at_ref or 'missing')[:12]}) is "
                f"not trusted; version {trust.current.get(path, '')[:12]} "
                "stays in force (see the trust chain)")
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
        result = verifier.verify_document(doc, kind, tree, check_tables)
        if not config.policy.doc_id_allowed(kind, doc.doc_id):
            result.errors.append(f"{doc.doc_id} is not a valid ID for kind "
                                 f"{kind}")
            result.complete = False
        if doc.doc_id in seen_ids:
            result.errors.append(f"{seen_ids[doc.doc_id]} has the same ID")
            result.complete = False
        seen_ids[doc.doc_id] = path
        if history:
            result.history = verifier.history(doc, result.blob)
        res.documents.append(result)

    # Signatures on the .qms/ files at the ref, for information: whether a
    # version is believed is decided by the trust chain.
    for path in CONFIG_FILES:
        if path in tree:
            doc = config_document(path, repo.cat_blob(tree[path].oid))
            res.config_documents.append(
                verifier.verify_document(doc, CONFIG_KIND, tree, False))

    res.ok = not res.errors and all(d.complete for d in res.documents)
    return res


def verify_tag(repo, tag_name, trust):
    """Checks one signature tag on its own, with the configuration in
    force at the end of the trust chain."""
    if trust.errors:
        return SignatureResult(tag=tag_name, errors=list(trust.errors))
    config, errors = load_config(repo, trust.current)
    if config is None:
        return SignatureResult(tag=tag_name, errors=errors)
    full = tag_name if tag_name.startswith("refs/") else f"refs/tags/{tag_name}"
    ref = repo.ref(full)
    if ref is None:
        return SignatureResult(tag=tag_name, errors=["no such tag"])
    return Verifier(repo, trust, config).verify_signature(ref)


def document_for_fill(repo, path, content, trust, rev="HEAD"):
    """A working-tree document's result, with what each row must show.

    Embedded files are taken from `rev`, which is what will be committed
    alongside the filled table.
    """
    if trust.errors:
        raise PolicyError("; ".join(trust.errors))
    config, errors = load_config(repo, trust.current)
    if config is None:
        raise PolicyError("; ".join(errors))
    kind = config.policy.kind_for_path(path)
    if kind is None:
        raise PolicyError(f"{path} is not a controlled document")
    doc = parse_document(path, content)
    tree = _tree(repo, repo.rev_parse_commit(rev))
    result = Verifier(repo, trust, config).verify_document(doc, kind, tree,
                                                           check_table=False)
    return doc, result
