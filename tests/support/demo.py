"""A demo QMS repository and a test-only signing helper.

The signing helper builds signature tags the way the service does (record,
SSH signature, timestamp tag), with overrides so tests can build the bad
cases too.  Each signature is made with an OIDC login at a login system of
the helper's own: it writes the login evidence object, and, as the
confirmer would, the confirmation of the login system's key.
"""

import copy
import dataclasses
import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from joserfc import jwt
from joserfc.jwk import RSAKey

from qms_signer.core import loginevidence, loginkeys, sshsig, tsa
from qms_signer.core.docparse import (CONFIG_FILES, config_document,
                                      parse_document)
from qms_signer.core.gitio import Repo
from qms_signer.core.policy import parse_policy, parse_registry
from qms_signer.core.tagformat import (Asset, SignatureRecord, SigTagName,
                                       build_tag_payload, format_message,
                                       format_time, format_token_message)
from qms_signer.core import tablefill
from qms_signer.core.trust import build_chain, pins_at
from qms_signer.core.verify import document_for_fill, verify_ref

from demo.seed.obsqms import fill_document_control, to_list_header

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
HEADERS = FIXTURES / "obs-qms-headers"
SOP_002 = "SOP-002--Document_and_Records_Controls_Procedure.md"
QM_001 = "QM-001--QualityManual.md"
ISS = "http://keycloak.localhost:8080/realms/demo"
TAGGER = "qms-signer <qms-signer@demo.localhost>"
CLIENT_ID = "qms-signer-oidc"

POLICY = {
    "version": 1,
    "kinds": {
        "qm": {"paths": ["QM-*.md"], "id_regex": "QM-[0-9]{3}"},
        "sop": {"paths": ["SOP-*.md"], "id_regex": "SOP-[0-9]{3}"},
        "wi": {"paths": ["WI-*.md"], "id_regex": "WI-[0-9]{3}"},
    },
    "roles": [
        {"name": "Author", "slug": "author", "meaning": "Authorship",
         "statement": "I wrote or revised this document and it is complete "
                      "and accurate to the best of my knowledge."},
        {"name": "Approver", "slug": "approver", "meaning": "Approval",
         "statement": "I approve this document for use."},
        {"name": "QA Representative", "slug": "qa-representative",
         "meaning": "QA Approval",
         "statement": "This document meets the requirements of the QMS."},
    ],
    "min_roles": {kind: {"QA Representative": 1}
                  for kind in ("qm", "sop", "wi", "qms-config")},
    "separation_of_duties": [["Author", "QA Representative"]],
    "one_row_per_person": False,
    "methods_allowed": ["oidc", "saml", "forgejo"],
    "max_tsa_skew_s": 120,
    "login_systems": [
        {"method": "oidc", "issuer": ISS, "client_id": CLIENT_ID},
        {"method": "saml", "entity_id": ISS,
         "metadata_url": f"{ISS}/protocol/saml/descriptor",
         "sp_entity_id": "qms-signer-saml"}],
}


def _person(pid, name, uid, user, n, roles):
    return {
        "id": pid, "legal_name": name, "email": f"{user}@demo.localhost",
        "forge": {"user_id": uid, "username": user},
        "identities": [
            {"method": "oidc", "iss": ISS,
             "sub": f"00000000-0000-4000-8000-{n:012d}"},
            {"method": "saml", "issuer": ISS, "attribute": "kc_user_id",
             "value": f"00000000-0000-4000-8000-{n:012d}"}],
        "roles": [{"role": r, "kinds": k} for r, k in roles],
        "training_ref": f"TR-{user}", "credentials_ref": f"CV-{user}",
        "valid_from": "2026-01-01T00:00:00Z",
    }


REGISTRY = {
    "version": 1,
    "people": [
        _person("p-alice", "Alice Smith", 8, "alice", 1,
                [("Author", ["qm", "sop", "wi"])]),
        _person("p-bob", "Bob Jones", 9, "bob", 2,
                [("Approver", ["qm", "sop", "wi"])]),
        _person("p-carol", "Carol Diaz", 10, "carol", 3,
                [("QA Representative", ["qm", "sop", "wi", "qms-config"])]),
        _person("p-dave", "Dave Lee", 11, "dave", 4,
                [("Approver", ["sop"])]),
        _person("p-mallory", "Mallory Grey", 12, "mallory", 5, []),
    ],
}


def dump_yaml(data):
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True).encode()


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


# --- signing helper -----------------------------------------------------------

class TestSigner:
    __test__ = False  # not a pytest test class

    def __init__(self, key_path, tsa_url, confirmer_key=None):
        self.key_path = Path(key_path)
        self.fingerprint = sshsig.fingerprint(self.key_path.with_suffix(".pub"))
        self.tsa_url = tsa_url
        self.confirmer_key = confirmer_key and Path(confirmer_key)
        # The helper's login system: the key that signs its ID tokens.
        self.login_key = RSAKey.generate_key(2048, parameters={"kid": "t1"})

    def login(self, repo, person, intent, when, *, key=None, claims=None):
        """A login made for `intent` (a mapping): writes the login evidence
        object and returns (the reply's SHA-256, the intent's ID)."""
        text = json.dumps(intent, sort_keys=True, separators=(",", ":"))
        oidc = dict(next(i for i in person.identities
                         if dict(i)["method"] == "oidc"))
        at = int(when.timestamp())
        body = {"iss": oidc["iss"], "aud": CLIENT_ID, "azp": CLIENT_ID,
                "sub": oidc["sub"], "iat": at, "exp": at + 300,
                "auth_time": at, "nonce": loginevidence.sha256_hex(text)}
        body.update(claims or {})
        body = {k: v for k, v in body.items() if v is not None}
        token = jwt.encode({"alg": "RS256", "kid": "t1"}, body,
                           key or self.login_key)
        data = loginevidence.build("oidc", token, text)
        ev = loginevidence.parse(data)
        if not repo.ref(f"refs/tags/{ev.tag}"):
            repo.update_ref(f"refs/tags/{ev.tag}", repo.write_blob(data))
        return ev.reply_sha256, ev.intent_id

    def confirm(self, repo, policy_blob, reply_sha256, *, key=None,
                confirmer_key=None, issuer=ISS, seen_at=None):
        """Writes the confirmation of the login system's key, as the
        confirmer would; returns the tag's name."""
        der = loginkeys.jwk_to_der((key or self.login_key).as_dict(
            private=False))
        signing_key = confirmer_key or self.confirmer_key
        record = loginkeys.KeyRecord(
            method="oidc", issuer=issuer, key_id="t1", key_der=der,
            source=f"{issuer}/certs", seen_at=seen_at or now(),
            reply_sha256=reply_sha256, policy_blob=policy_blob,
            confirmer_version="0.1.0", confirmer_key=sshsig.fingerprint(
                signing_key.with_name(signing_key.name + ".pub")))
        ref = f"refs/tags/{record.tag}"
        if repo.ref(ref):
            return record.tag
        data = loginkeys.format_record(record)
        token = tsa.request_token(self.tsa_url, data)
        payload = build_tag_payload(
            repo.write_blob(data), "blob", record.tag,
            "qms-confirm <qms-confirm@demo.localhost>", now(),
            format_token_message(token))
        repo.update_ref(ref, repo.mktag(payload + sshsig.sign(
            payload, signing_key, namespace=sshsig.CONFIRMER_NAMESPACE)))
        return record.tag

    def sign(self, repo, commit, path, person, role_name, *, policy,
             policy_blob, registry_blob, overrides=None, message=None,
             tag_name=None, canonical=None, skip_ts=False, ts_data=None,
             key_path=None, fingerprint=None, intent=None, login=None,
             confirm=True):
        """Creates the signature tag (and timestamp tag) for one row.
        `intent` replaces fields of the intent, `login` is passed to
        `self.login`, and `confirm=False` leaves the login system's key
        without a confirmation."""
        tree = {e.path: e for e in repo.ls_tree(commit)}
        content = repo.cat_blob(tree[path].oid)
        doc = (config_document(path, content) if path in CONFIG_FILES
               else parse_document(path, content))
        canonical = doc.canonical if canonical is None else canonical
        blob = repo.write_blob(canonical)
        assets = []
        for a in doc.assets:
            data = repo.cat_blob(tree[a].oid)
            assets.append(Asset(a, tree[a].oid,
                                hashlib.sha256(data).hexdigest()))
        role = policy.roles[role_name]
        oidc = dict(next(i for i in person.identities
                         if dict(i)["method"] == "oidc"))
        t = now()
        logged_in = t - timedelta(seconds=10)
        reply, intent_id = self.login(repo, person, {
            "version": 1, "created": format_time(t - timedelta(seconds=30)),
            "person": person.id,
            "items": [{"document": doc.doc_id, "blob": blob,
                       "role": role.name}], **(intent or {})},
            logged_in, **(login or {}))
        if confirm and self.confirmer_key:
            self.confirm(repo, policy_blob, reply)
        rec = SignatureRecord(
            document=doc.doc_id, title=doc.title, revision=doc.revision,
            path=path, canonical_form=doc.canonical_form, blob=blob,
            content_sha256=hashlib.sha256(canonical).hexdigest(),
            assets=assets, role=role.name, meaning=role.meaning,
            statement=role.statement, signer_name=person.legal_name,
            signer_email=person.email, signer_id=person.id,
            forge_username=person.forge_username,
            forge_user_id=person.forge_user_id, signed_at=t,
            pull_request="http://forgejo.localhost:3000/demo-institute/"
                         "obs-qms/pulls/1",
            head_commit=commit, base_commit=commit,
            registry_blob=registry_blob, policy_blob=policy_blob,
            auth_method="oidc",
            auth_subject=f"iss={oidc['iss']}; sub={oidc['sub']}",
            auth_time=logged_in,
            auth_evidence=f"sha256:{reply}", intent_id=intent_id,
            batch_index=1, batch_size=1, service_version="0.1.0",
            service_key=fingerprint or self.fingerprint)
        if overrides:
            rec = dataclasses.replace(rec, **overrides)
        if message is None:
            message = format_message(rec)
        name = tag_name or SigTagName(doc.doc_id, blob, role.slug, person.id)
        payload = build_tag_payload(blob, "blob", name.sig, TAGGER,
                                    rec.signed_at, message)
        signature = sshsig.sign(payload, key_path or self.key_path)
        oid = repo.mktag(payload + signature)
        repo.update_ref(f"refs/tags/{name.sig}", oid)
        if not skip_ts:
            data = repo.cat_tag(oid) if ts_data is None else ts_data
            token = tsa.request_token(self.tsa_url, data)
            ts_payload = build_tag_payload(oid, "tag", name.ts, TAGGER, now(),
                                           format_token_message(token))
            repo.update_ref(f"refs/tags/{name.ts}", repo.mktag(ts_payload))
        return name


# --- demo repository ----------------------------------------------------------

def controlled_text(name, full_sop_002=True):
    """An obs-qms document as the setup step releases it: the Document
    Control list, revision 1 and an effective date filled in."""
    source = (FIXTURES / "obs-qms" / name
              if name == SOP_002 and full_sop_002 else HEADERS / name)
    return fill_document_control(to_list_header(source.read_text()))


class DemoRepo:
    def __init__(self, path, signer):
        self.path = Path(path)
        self.repo = Repo(path)
        self.signer = signer

    def git(self, *args):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Alice Smith",
                   GIT_AUTHOR_EMAIL="alice@demo.localhost",
                   GIT_COMMITTER_NAME="Alice Smith",
                   GIT_COMMITTER_EMAIL="alice@demo.localhost")
        out = subprocess.run(["git", "-C", str(self.path), *args], env=env,
                             capture_output=True, check=True)
        return out.stdout.decode().strip()

    @classmethod
    def create(cls, path, signer, *, allowed_signers, tsa_roots,
               docs=(SOP_002,), policy=None, registry=None, full_sop_002=True):
        demo = cls(path, signer)
        demo.path.mkdir(parents=True, exist_ok=True)
        demo.git("init", "-q", "-b", "main")
        files = {
            ".qms/policy.yaml": dump_yaml(policy or POLICY),
            ".qms/signers.yaml": dump_yaml(registry or REGISTRY),
            ".qms/allowed_signers": allowed_signers,
            ".qms/tsa-roots.pem": tsa_roots,
        }
        for name in docs:
            files[name] = controlled_text(name, full_sop_002).encode()
        if QM_001 in docs:
            files["media/qm-fig1.png"] = (
                FIXTURES / "obs-qms/media/qm-fig1.png").read_bytes()
        demo.commit(files, "Initial")
        demo.pins = pins_at(demo.repo, demo.head)  # the genesis record
        return demo

    def commit(self, files, message):
        for name, data in files.items():
            p = self.path / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data if isinstance(data, bytes) else data.encode())
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.head

    @property
    def head(self):
        return self.git("rev-parse", "HEAD")

    def blob(self, path, rev="HEAD"):
        return self.git("rev-parse", f"{rev}:{path}")

    def chain(self, rev="HEAD"):
        return build_chain(self.repo, rev, self.pins)

    def in_force(self, rev="HEAD"):
        """The .qms/ blob IDs in force at rev, by the trust chain."""
        return self.chain(rev).current

    def policy(self, rev="HEAD"):
        return parse_policy(self.repo.cat_blob(
            self.in_force(rev)[".qms/policy.yaml"]))

    def registry(self, rev="HEAD"):
        return parse_registry(self.repo.cat_blob(
            self.in_force(rev)[".qms/signers.yaml"]))

    def sign(self, path, person_id, role, *, signer=None, config_rev="HEAD",
             **kw):
        """Signs `path` at HEAD under the configuration in force at
        `config_rev`, as the service would."""
        blobs = self.in_force(config_rev)
        return (signer or self.signer).sign(
            self.repo, self.head, path,
            self.registry(config_rev).people[person_id], role,
            policy=self.policy(config_rev),
            policy_blob=blobs[".qms/policy.yaml"],
            registry_blob=blobs[".qms/signers.yaml"], **kw)

    def commit_config(self, files, message,
                      signers=(("p-carol", "QA Representative"),)):
        """Commits a change to .qms/ files and has it signed under the
        configuration in force before it."""
        before = self.head
        self.commit(files, message)
        for path in files:
            for person_id, role in signers:
                self.sign(path, person_id, role, config_rev=before)
        return self.head

    def fill(self, *paths):
        """Fills the Approvals tables from the signatures, and commits."""
        trust = self.chain()
        files = {}
        for path in paths:
            content = (self.path / path).read_bytes()
            doc, result = document_for_fill(self.repo, path, content, trust)
            files[path] = tablefill.fill(doc, result.expected)
        return self.commit(files, "Fill Approvals tables")

    def verify(self, rev="HEAD", trust=None, check_tables=True,
               history=False):
        trust = trust or self.chain(rev)
        return verify_ref(self.repo, rev, trust, check_tables, history)

    def document(self, path, rev="HEAD", trust=None, check_tables=False):
        """One document's result.  By default the table is not checked, as
        on a pull request still collecting signatures."""
        result = self.verify(rev, trust, check_tables)
        return next(d for d in result.documents + result.config_documents
                    if d.path == path)


def registry_with(changes):
    """A copy of REGISTRY with some people's fields replaced."""
    reg = copy.deepcopy(REGISTRY)
    for p in reg["people"]:
        p.update(changes.get(p["id"], {}))
    return reg
