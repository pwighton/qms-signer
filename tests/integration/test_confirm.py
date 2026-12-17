"""The confirmer (confirm.py, `qms-confirm`): a login-system key is
confirmed only if it verifies a reply and the login system publishes it."""

import json
import subprocess

import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey

from qms_signer import confirm
from qms_signer.core import loginevidence, loginkeys, sshsig
from qms_signer.core.gitio import Repo
from qms_signer.core.tagformat import (build_tag_payload,
                                       format_token_message,
                                       parse_tag_object)

from tests.integration import test_service_oidc as oidc_site
from tests.integration import test_service_saml as saml_site
from tests.integration.test_service_oidc import site  # noqa: F401
from tests.support.demo import ISS

TAGGER = "qms-confirm <qms-confirm@test>"


def reply_hash(h):
    [tag] = h.remote_git("tag", "-l", "ev/*").split()
    return tag.removeprefix("ev/")


def workcopy(h, tmp_path):
    """The confirmer's own copy of the repository, fetched as it does."""
    path = tmp_path / "confirm.git"
    repo = Repo(path)
    if not path.exists():
        path.mkdir()
        repo.run("init", "--quiet", "--bare")
    repo.run("fetch", "--quiet", "--force", str(h.remote),
             "+refs/heads/main:refs/heads/main", "+refs/tags/*:refs/tags/*")
    return repo


def run(h, tmp_path, ssh_key, local_tsa, reply=None, key=None, fetch=None,
        **kw):
    def from_fake(url):
        return confirm.http_get(url.replace(ISS, h.idp.internal))
    return confirm.confirm(
        workcopy(h, tmp_path), "refs/heads/main",
        next(iter(h.cfg.repos.values())).pins,
        reply or reply_hash(h), key or ssh_key.confirmer, [local_tsa.url],
        push_url=str(h.remote), tagger=TAGGER, fetch=fetch or from_fake,
        **kw)


def confirmation(h, tag, ssh_key, local_tsa):
    repo = Repo(h.remote)
    return loginkeys.read(repo, f"refs/tags/{tag}", ssh_key.allowed_signers,
                          local_tsa.root_pem)


def test_a_published_key_that_verifies_the_reply_is_confirmed(
        site, tmp_path, ssh_key, local_tsa):
    h = site
    oidc_site.sign_with(h)
    out = run(h, tmp_path, ssh_key, local_tsa)
    assert (out.made, out.issuer, out.key_id) == (True, ISS, "k1")
    der = loginkeys.jwk_to_der(h.idp.key.as_dict(private=False))
    assert out.tag == f"loginkey/oidc/{loginkeys.key_sha256(der)}"
    assert h.remote_git("tag", "-l", "loginkey/*") == out.tag
    found = confirmation(h, out.tag, ssh_key, local_tsa)
    assert found.valid, found.problems
    rec = found.record
    assert (rec.method, rec.issuer, rec.key_id) == ("oidc", ISS, "k1")
    assert rec.source == f"{ISS}/certs".replace(ISS, h.idp.internal)
    assert rec.reply_sha256 == reply_hash(h)
    assert rec.confirmer_key == sshsig.fingerprint(
        ssh_key.confirmer.with_suffix(".pub"))
    # The key in the record is the one that checks the reply, by openssl.
    ev = loginevidence.load(Repo(h.remote), reply_hash(h))
    assert loginkeys.verify_id_token(loginkeys.parse_id_token(ev.reply),
                                     rec.key_pem)
    # Asked again, it says so and pushes nothing.
    again = run(h, tmp_path, ssh_key, local_tsa)
    assert (again.made, again.tag) == (False, out.tag)


def test_a_key_the_login_system_no_longer_publishes_is_not_confirmed(
        site, tmp_path, ssh_key, local_tsa):
    h = site
    oidc_site.sign_with(h)
    h.idp.key = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    with pytest.raises(confirm.NotPublished, match="does not verify"):
        run(h, tmp_path, ssh_key, local_tsa)
    assert h.remote_git("tag", "-l", "loginkey/*") == ""


def test_a_reply_signed_with_the_administrators_own_key_is_not_confirmed(
        site, tmp_path, ssh_key, local_tsa):
    """The forgery M8 is about: whoever runs the service writes a reply in
    Bob's name, signed with a key of their own, and pushes it."""
    h = site
    oidc_site.sign_with(h)
    repo = Repo(h.remote)
    genuine = loginevidence.load(repo, reply_hash(h))
    claims = loginkeys.parse_id_token(genuine.reply).claims
    own = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    forged = jwt.encode({"alg": "RS256", "kid": "k1"}, claims, own)
    data = loginevidence.build("oidc", forged, genuine.intent)
    ev = loginevidence.parse(data)
    repo.run("update-ref", f"refs/tags/{ev.tag}", repo.write_blob(data))
    with pytest.raises(confirm.NotPublished):
        run(h, tmp_path, ssh_key, local_tsa, reply=ev.reply_sha256)
    assert h.remote_git("tag", "-l", "loginkey/*") == ""


def test_what_else_stops_a_confirmation(site, tmp_path, ssh_key, local_tsa,
                                        rogue_key):
    h = site
    oidc_site.sign_with(h)
    with pytest.raises(confirm.ConfirmError, match="not in the repository"):
        run(h, tmp_path, ssh_key, local_tsa, reply="0" * 64)
    with pytest.raises(confirm.ConfirmError, match="confirmer's key"):
        run(h, tmp_path, ssh_key, local_tsa, key=rogue_key.path)
    # The service's own key is not the confirmer's.
    with pytest.raises(confirm.ConfirmError, match="confirmer's key"):
        run(h, tmp_path, ssh_key, local_tsa, key=ssh_key.path)

    def elsewhere(url):
        doc = json.loads(confirm.http_get(url.replace(ISS, h.idp.internal)))
        if "issuer" in doc:
            doc["issuer"] = "https://elsewhere.test"
        return json.dumps(doc).encode()
    with pytest.raises(confirm.ConfirmError, match="describe itself"):
        run(h, tmp_path, ssh_key, local_tsa, fetch=elsewhere)

    def down(url):
        raise confirm.ConfirmError(f"{url} could not be fetched")
    with pytest.raises(confirm.ConfirmError, match="could not be fetched"):
        run(h, tmp_path, ssh_key, local_tsa, fetch=down)
    assert h.remote_git("tag", "-l", "loginkey/*") == ""


def test_a_confirmation_signed_with_the_service_key_does_not_count(
        site, tmp_path, ssh_key, local_tsa):
    """Each key is allowed only in its own namespace."""
    h = site
    oidc_site.sign_with(h)
    out = run(h, tmp_path, ssh_key, local_tsa)
    repo = Repo(h.remote)
    tag = parse_tag_object(repo.run("cat-file", "tag",
                                    f"refs/tags/{out.tag}"))
    record = repo.cat_blob(tag.object)
    for namespace in (sshsig.NAMESPACE, sshsig.CONFIRMER_NAMESPACE):
        payload = build_tag_payload(
            tag.object, "blob", out.tag, TAGGER, loginkeys.parse_record(
                record).seen_at, format_token_message(
                    local_tsa_token(local_tsa, record)))
        oid = repo.mktag(payload + sshsig.sign(payload, ssh_key.path,
                                               namespace=namespace))
        repo.run("update-ref", "refs/tags/loginkey/copy", oid)
        found = loginkeys.read(repo, "refs/tags/loginkey/copy",
                               ssh_key.allowed_signers, local_tsa.root_pem)
        assert "the confirmer's signature does not verify" in found.problems


def local_tsa_token(local_tsa, data):
    from qms_signer.core import tsa
    return tsa.request_token(local_tsa.url, data)


def test_the_command_confirms_and_reports(site, tmp_path, ssh_key,
                                          local_tsa, capsys):
    from qms_signer.cli import confirm_main
    h = site
    oidc_site.sign_with(h)
    pins = tmp_path / "pins.toml"
    pins.write_text(next(iter(h.cfg.repos.values())).pins.to_toml())
    args = ["--repo-url", str(h.remote), "--pins", str(pins), "--key",
            str(ssh_key.confirmer), "--tsa", local_tsa.url, "--rewrite",
            f"{ISS}={h.idp.internal}", "--workdir", str(tmp_path / "work")]
    assert confirm_main.main([*args, "--reply", reply_hash(h)]) == 0
    assert capsys.readouterr().out.startswith("confirmed: loginkey/oidc/")
    assert confirm_main.main([*args, "--reply", reply_hash(h)]) == 0
    assert capsys.readouterr().out.startswith("already confirmed: ")
    assert confirm_main.main([*args, "--reply", "0" * 64]) == 2
    assert confirm_main.main([*args, "--reply", "nonsense"]) == 2
    # The login system changes its keys before the confirmer is asked.
    h.remote_git("update-ref", "-d", "refs/tags/" + h.remote_git(
        "tag", "-l", "loginkey/*"))
    h.idp.key = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    args[-1] = str(tmp_path / "work2")
    capsys.readouterr()
    assert confirm_main.main([*args, "--reply", reply_hash(h)]) == 1
    assert "NOT CONFIRMED" in capsys.readouterr().err


# --- SAML --------------------------------------------------------------------

@pytest.fixture
def saml(signing_harness, tmp_path):
    yield from saml_site.site.__wrapped__(signing_harness, tmp_path)


@pytest.mark.skipif(saml_site.XMLSEC is None, reason="needs xmlsec1")
def test_a_saml_certificate_is_confirmed(saml, tmp_path, ssh_key, local_tsa):
    h = saml
    saml_site.sign_with(h)

    def metadata(url):
        assert url == f"{ISS}/protocol/saml/descriptor"
        return h.idp.metadata.encode()
    out = run(h, tmp_path, ssh_key, local_tsa, fetch=metadata,
              xmlsec_binary=saml_site.XMLSEC)
    assert out.made and out.tag.startswith("loginkey/saml/")
    found = confirmation(h, out.tag, ssh_key, local_tsa)
    assert found.valid, found.problems
    assert found.record.key_pem.startswith(b"-----BEGIN CERTIFICATE-----\n")
    cert = subprocess.run(["openssl", "x509", "-noout", "-subject"],
                          input=found.record.key_pem,
                          capture_output=True).stdout
    assert b"idp" in cert

    # The impostor: the same entity ID with another certificate.
    def impostor(url):
        from saml2.metadata import entity_descriptor
        return str(entity_descriptor(h.idp.impostor.config)).encode()
    h.remote_git("update-ref", "-d", f"refs/tags/{out.tag}")
    with pytest.raises(confirm.NotPublished):
        run(h, tmp_path, ssh_key, local_tsa, fetch=impostor,
            xmlsec_binary=saml_site.XMLSEC)


# --- the service asks, watches, and tells QA --------------------------------

CONFIRM_REPO = "demo-institute/qms-confirm"


@pytest.fixture
def asking(site):
    from qms_signer.service.config import Confirm
    site.cfg.confirm = Confirm(repository=CONFIRM_REPO)
    return site


def requests_of(h):
    return [dict(r) for r in h.svc.connect().execute(
        "SELECT * FROM key_requests ORDER BY created")]


def events(h, prefix="login_key."):
    from qms_signer.service import audit
    return [e["event"] for e in audit.entries(h.svc.connect())
            if e["event"].startswith(prefix)]


def test_a_new_key_is_asked_about_confirmed_and_qa_is_told(
        asking, tmp_path, ssh_key, local_tsa):
    from qms_signer.service import keyconfirm
    h = asking
    oidc_site.sign_with(h)
    # The signing asked the confirmer at once, for this reply.
    [(repo, workflow, body)] = h.fake.dispatches
    assert (repo, workflow, body["ref"]) == (CONFIRM_REPO, "confirm.yml",
                                             "main")
    assert body["inputs"] == {"repository": "demo-institute/obs-qms",
                              "reply": reply_hash(h)}
    [row] = requests_of(h)
    assert (row["state"], row["asked"], row["key_id"]) == ("pending", 1, "k1")
    # Nothing yet: the worker waits, and does not ask again before 2 minutes.
    conn = h.svc.connect()
    assert keyconfirm.sweep(h.svc, conn) == 1
    assert len(h.fake.dispatches) == 1
    assert not [m for m in h.sent if "signing key" in m[1]]
    # The confirmer does its work; the worker's next look finds it.
    out = run(h, tmp_path, ssh_key, local_tsa)
    assert keyconfirm.sweep(h.svc, conn) == 0
    assert requests_of(h)[0]["state"] == "confirmed"
    assert events(h) == ["login_key.asked", "login_key.confirmed"]
    [(to, subject, text)] = [m for m in h.sent if "signing key" in m[1]]
    assert to == ["carol@demo.localhost"]
    assert subject == ("qms-signer: the login system's signing key was "
                       "confirmed")
    assert "recorded for the first time" in text
    assert f"Login system: {ISS} (OIDC)" in text and "Key ID: k1" in text
    assert f"Record: the tag {out.tag}" in text
    assert "No action is needed" in text
    # Nothing more is sent, and nothing more is asked.
    keyconfirm.sweep(h.svc, conn)
    assert len(h.fake.dispatches) == 1
    assert len([m for m in h.sent if "signing key" in m[1]]) == 1


def test_a_changed_key_is_reported_as_a_change(asking, tmp_path, ssh_key,
                                               local_tsa):
    from qms_signer.service import keyconfirm
    h = asking
    conn = h.svc.connect()
    oidc_site.sign_with(h)
    first = reply_hash(h)
    run(h, tmp_path, ssh_key, local_tsa)
    keyconfirm.sweep(h.svc, conn)
    h.sent.clear()
    # The login system changes its keys; Carol signs with the new one.
    # (The fake provider names every key "k1".)
    h.idp.key = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    oidc_site.sign_with(h, name="carol", rows=("SOP-002|QA Representative",))
    second = [t.removeprefix("ev/") for t in h.remote_git(
        "tag", "-l", "ev/*").split() if t != f"ev/{first}"]
    assert len(second) == 1 and len(h.fake.dispatches) == 2
    run(h, tmp_path, ssh_key, local_tsa, reply=second[0])
    keyconfirm.sweep(h.svc, conn)
    [(_, subject, text)] = [m for m in h.sent if "signing key" in m[1]]
    assert subject == ("qms-signer: the login system's signing key changed "
                       "and was confirmed")
    assert "has a new signing key" in text
    der = loginkeys.jwk_to_der(h.idp.key.as_dict(private=False))
    assert f"Key SHA-256: {loginkeys.key_sha256(der)}" in text
    assert len(h.remote_git("tag", "-l", "loginkey/*").split()) == 2


def test_a_key_already_confirmed_is_not_asked_about(asking, tmp_path,
                                                    ssh_key, local_tsa):
    from qms_signer.service import keyconfirm
    h = asking
    oidc_site.sign_with(h)
    run(h, tmp_path, ssh_key, local_tsa)
    keyconfirm.sweep(h.svc, h.svc.connect())
    h.sent.clear()
    oidc_site.sign_with(h, name="carol", rows=("SOP-002|QA Representative",))
    assert len(h.fake.dispatches) == 1  # only the first signing asked
    assert [r["state"] for r in requests_of(h)] == ["confirmed"] * 2
    assert not [m for m in h.sent if "signing key" in m[1]]


def test_the_service_asks_three_times_then_gives_up_and_alerts_qa(asking):
    from qms_signer.service import keyconfirm
    h = asking
    conn = h.svc.connect()
    oidc_site.sign_with(h)
    start = requests_of(h)[0]["created"]
    for after, asked in ((60, 1), (121, 2), (300, 2), (601, 3), (900, 3)):
        assert keyconfirm.sweep(h.svc, conn, now=start + after) == 1
        assert len(h.fake.dispatches) == asked, after
    assert not [m for m in h.sent if "confirmed" in m[1]]
    # Ten minutes after the last try, with no confirmation, it gives up.
    last = requests_of(h)[0]["last_asked"]
    assert keyconfirm.sweep(h.svc, conn, now=last + 601) == 0
    assert requests_of(h)[0]["state"] == "unconfirmed"
    [(to, subject, text)] = [m for m in h.sent if "NOT" in m[1]]
    assert subject == "qms-signer: a login could NOT be confirmed"
    assert "after 3 requests" in text and "do not count" in text
    assert f"ev/{reply_hash(h)}" in text and CONFIRM_REPO in text
    assert events(h) == ["login_key.asked", "login_key.unconfirmed"]
    # It is not asked about, or reported, again.
    keyconfirm.sweep(h.svc, conn, now=last + 5000)
    assert len(h.fake.dispatches) == 3
    assert len([m for m in h.sent if "NOT" in m[1]]) == 1


def test_a_request_forgejo_refuses_is_tried_again(asking):
    from qms_signer.service import keyconfirm
    h = asking
    h.fake.dispatch_fails = True
    _, _, r = oidc_site.sign_with(h)
    assert r.headers["Location"].endswith("/receipt")  # the signing stands
    assert not h.fake.dispatches
    h.fake.dispatch_fails = False
    start = requests_of(h)[0]["created"]
    keyconfirm.sweep(h.svc, h.svc.connect(), now=start + 121)
    assert len(h.fake.dispatches) == 1


def test_without_a_confirm_section_nothing_is_asked(site):
    from qms_signer.service import keyconfirm
    oidc_site.sign_with(site)
    assert not site.fake.dispatches and not requests_of(site)
    assert keyconfirm.sweep(site.svc, site.svc.connect()) == 0


def test_a_key_confirmed_after_giving_up_still_counts(asking, tmp_path,
                                                      ssh_key, local_tsa):
    """The runner was down; the forge's administrator starts it and the
    service is told to ask again."""
    from qms_signer.service import keyconfirm
    h = asking
    conn = h.svc.connect()
    oidc_site.sign_with(h)
    start = requests_of(h)[0]["created"]
    for after in (121, 601):
        keyconfirm.sweep(h.svc, conn, now=start + after)
    last = requests_of(h)[0]["last_asked"]
    keyconfirm.sweep(h.svc, conn, now=last + 601)
    assert requests_of(h)[0]["state"] == "unconfirmed"
    state = h.check(1)
    assert (state.signed, state.waiting, state.state) == (0, 1, "pending")
    # `qms-signer confirm-keys`: the request is open again and asked anew.
    assert keyconfirm.ask_again(h.svc, conn) == 1
    assert keyconfirm.pending(conn) == 1
    assert keyconfirm.sweep(h.svc, conn) == 1
    assert len(h.fake.dispatches) == 4
    run(h, tmp_path, ssh_key, local_tsa)
    assert keyconfirm.sweep(h.svc, conn) == 0
    assert requests_of(h)[0]["state"] == "confirmed"
    assert events(h) == ["login_key.asked", "login_key.unconfirmed",
                         "login_key.asked_again", "login_key.asked",
                         "login_key.confirmed"]
    assert h.check(1).signed == 1
    assert keyconfirm.ask_again(h.svc, conn) == 0


def test_a_confirmation_that_arrives_unasked_is_recorded(asking, tmp_path,
                                                         ssh_key, local_tsa):
    """A request given up on is still watched: another signing, or the
    administrator by hand, may get the key confirmed."""
    from qms_signer.service import keyconfirm
    h = asking
    conn = h.svc.connect()
    oidc_site.sign_with(h)
    conn.execute("UPDATE key_requests SET state = 'unconfirmed'")
    run(h, tmp_path, ssh_key, local_tsa)
    assert keyconfirm.sweep(h.svc, conn) == 0
    assert requests_of(h)[0]["state"] == "confirmed"


def test_a_waiting_row_is_not_offered_again(asking, tmp_path, ssh_key,
                                            local_tsa):
    """Bob and Dave are both Approvers.  While Bob's signature waits for
    the confirmation, the row is his: neither is offered it."""
    h = asking
    client, _, _ = oidc_site.sign_with(h)
    receipt = oidc_site._text(client.get(
        f"/intent/{requests_of(h) and h.svc.connect().execute(
            'SELECT id FROM intents').fetchone()[0]}/receipt"))
    assert "Your signature counts once the key is confirmed" in receipt
    page = client.get("/r/demo-institute/obs-qms/pulls/1").get_data(
        as_text=True)
    assert 'value="SOP-002|Approver"' not in page
    dave = oidc_site.login(h, "dave").get(
        "/r/demo-institute/obs-qms/pulls/1").get_data(as_text=True)
    assert 'value="SOP-002|Approver"' not in dave
    assert "Signed by Bob Jones; the signature counts once" in " ".join(
        dave.split())
    from datetime import datetime, timezone
    from qms_signer.service import ceremony
    state = h.check(1)
    people = state.config.registry.people
    for person, why in (("p-dave", "every Approver row is signed already"),
                        ("p-bob", "You already signed as Approver")):
        with pytest.raises(ceremony.CannotSign, match=why):
            ceremony.plan(state, people[person],
                          [(state.documents[0].path, "Approver")],
                          datetime.now(timezone.utc))
    run(h, tmp_path, ssh_key, local_tsa)
    h.check(1)
    page = client.get("/r/demo-institute/obs-qms/pulls/1").get_data(
        as_text=True)
    assert "Signed by Bob Jones (you), " in " ".join(page.split())


def test_check_config_checks_the_login_systems_and_the_confirmer(asking,
                                                                 capsys):
    from qms_signer.cli import signer_main
    h = asking
    full = "demo-institute/obs-qms"
    assert signer_main._check_login_systems(h.svc, full)
    assert signer_main._check_confirm(h.cfg)
    out = capsys.readouterr().out
    assert f"confirmer's key in {full}: SHA256:" in out
    assert f"confirmer: the workflow confirm.yml of {CONFIRM_REPO}" in out
    # The policy names the login system by another client ID.
    h.cfg.auth.oidc.client_id = "another-name"
    assert not signer_main._check_login_systems(h.svc, full)
    assert "does not name the OIDC login system" in capsys.readouterr().out
    h.cfg.auth.oidc.client_id = oidc_site.CLIENT_ID
    # The service would accept logins the verifier would refuse.
    h.cfg.auth.auth_skew_s = 500
    assert not signer_main._check_login_systems(h.svc, full)
    assert "auth_skew_s (500 s) is larger" in capsys.readouterr().out
    h.cfg.auth.auth_skew_s = 60
    h.cfg.confirm = None
    assert not signer_main._check_confirm(h.cfg)
    assert "no [confirm] section" in capsys.readouterr().out
