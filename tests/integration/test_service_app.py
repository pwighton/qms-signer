"""The web app: identifying people, the webhook, the read-only signing page,
the document view and the health check (design plan, Steps 2 and 3)."""

import hashlib
import hmac
import json
import re
import secrets
import time
from html import unescape
from urllib.parse import parse_qs, urlparse

import pytest

from qms_signer.service import db
from qms_signer.service.app import create_app

from tests.support.demo import FIXTURES, QM_001, SOP_002, controlled_text
from tests.support.service import FULL

PAGE = f"/r/{FULL}/pulls/1"
CAN_SIGN = "You can sign this row."


@pytest.fixture
def site(harness):
    h = harness
    h.branch("topic1")
    figure = (FIXTURES / "obs-qms/media/qm-fig1.png").read_bytes()
    h.demo.commit({SOP_002: controlled_text(SOP_002),
                   QM_001: controlled_text(QM_001),
                   "media/qm-fig1.png": figure}, "First release")
    h.open_pull(1, title="First release of the QMS")
    app = create_app(h.cfg, h.svc)
    app.config["TESTING"] = True
    h.app = app
    h.client = app.test_client()
    return h


def login(h, user_id, username, readable=(FULL,)):
    sid = secrets.token_urlsafe(16)
    db.save_session(h.svc.connect(), sid, {
        "user": {"id": user_id, "username": username, "name": username},
        "readable": list(readable), "login_at": time.time()},
        time.time() + 1800)
    h.client.set_cookie("qms_signer_session", sid)
    return sid


def _hook(h, event, payload, secret="hook-secret"):
    body = json.dumps(payload).encode()
    sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return h.client.post("/hooks/forgejo", data=body, headers={
        "X-Forgejo-Event": event, "X-Forgejo-Signature": sig,
        "Content-Type": "application/json"})


def _rows(html):
    """Each row on the signing page: (anchor, status text)."""
    rows = re.findall(r'<tr id="([^"]+)"[^>]*>(.*?)</tr>', html, re.S)
    return {a: " ".join(re.sub(r"<[^>]+>", " ", body).split())
            for a, body in rows}


# --- health and webhook -----------------------------------------------------

def test_health(site):
    r = site.client.get("/healthz")
    assert r.status_code == 200 and r.json["ok"]


def test_with_no_repositories_yet_the_home_page_points_to_enrolment(site):
    site.cfg.repos = {}
    html = site.client.get("/").get_data(as_text=True)
    assert "does not look after any repository yet" in html
    assert 'href="/enroll"' in html


def test_a_webhook_with_a_bad_signature_is_refused(site):
    r = _hook(site, "pull_request", {"number": 1, "repository":
                                     {"full_name": FULL}}, secret="wrong")
    assert r.status_code == 403
    assert db.take_jobs(site.svc.connect()) == []


def test_webhooks_queue_jobs(site):
    assert _hook(site, "pull_request", {"number": 1, "repository": {
        "full_name": FULL}}).status_code == 202
    assert _hook(site, "pull_request_sync", {"number": 1, "repository": {
        "full_name": FULL}}).status_code == 202
    assert _hook(site, "push", {"ref": "refs/heads/main", "repository": {
        "full_name": FULL}}).status_code == 202
    assert _hook(site, "push", {"ref": "refs/heads/topic1", "repository": {
        "full_name": FULL}}).status_code == 202
    assert _hook(site, "pull_request", {"number": 5, "repository": {
        "full_name": "other/repo"}}).status_code == 202
    assert db.take_jobs(site.svc.connect()) == [
        (FULL, "pull", 1), (FULL, "branch", None)]


# --- identifying people (Step 2) --------------------------------------------

def test_the_page_needs_a_login(site):
    r = site.client.get(PAGE)
    assert r.status_code == 302
    assert r.headers["Location"].startswith("/login?next=")


def test_login_goes_to_forgejo_with_the_fixed_scope_and_pkce(site):
    r = site.client.get(f"/login?next={PAGE}")
    url = urlparse(r.headers["Location"])
    q = parse_qs(url.query)
    assert f"{url.scheme}://{url.netloc}{url.path}" == \
        "http://forgejo.test/login/oauth/authorize"
    assert q["scope"] == ["openid profile read:repository"]
    assert q["code_challenge_method"] == ["S256"]
    assert q["redirect_uri"] == ["http://signer.test/auth/forgejo/callback"]
    assert q["client_id"] == ["client-id"]


def _callback(site, monkeypatch, token):
    oauth = site.app.extensions["authlib.integrations.flask_client"]
    monkeypatch.setattr(oauth.forgejo, "authorize_access_token",
                        lambda **kw: token)
    site.client.get(f"/login?next={PAGE}")
    before = site.client.get_cookie("qms_signer_session").value
    r = site.client.get("/auth/forgejo/callback?code=c&state=s")
    after = site.client.get_cookie("qms_signer_session").value
    return r, before, after


def test_the_callback_identifies_the_person_and_checks_read_access(
        site, monkeypatch):
    site.fake.readers["tok-bob"] = True
    r, before, after = _callback(site, monkeypatch, {
        "access_token": "tok-bob",
        "userinfo": {"sub": "9", "preferred_username": "bob",
                     "name": "Bob Jones"}})
    assert r.status_code == 302 and r.headers["Location"] == PAGE
    assert before != after  # a new session ID at login
    assert db.load_session(site.svc.connect(), before) is None
    data, expires = db.load_session(site.svc.connect(), after)
    assert data["user"] == {"id": 9, "username": "bob", "name": "Bob Jones"}
    assert data["readable"] == [FULL]
    assert "tok-bob" not in json.dumps(data)  # the token is not kept
    assert abs(expires - (data["login_at"] + 1800)) < 1
    assert site.client.get(PAGE).status_code == 200


def test_someone_who_cannot_read_the_repository_sees_nothing(
        site, monkeypatch):
    _callback(site, monkeypatch, {
        "access_token": "tok-x",
        "userinfo": {"sub": "40", "preferred_username": "x", "name": "X"}})
    assert site.client.get(PAGE).status_code == 404


def test_logging_out_ends_the_session(site):
    sid = login(site, 9, "bob")
    page = site.client.get(PAGE).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page)[1]
    assert site.client.post("/logout").status_code == 400  # no CSRF token
    r = site.client.post("/logout", data={"csrf_token": token})
    assert r.status_code == 200
    assert db.load_session(site.svc.connect(), sid) is None
    assert site.client.get(PAGE).status_code == 302


def test_an_expired_session_is_not_accepted(site):
    sid = secrets.token_urlsafe(16)
    db.save_session(site.svc.connect(), sid, {
        "user": {"id": 9, "username": "bob"}, "readable": [FULL],
        "login_at": time.time() - 3600}, time.time() - 1)
    site.client.set_cookie("qms_signer_session", sid)
    assert site.client.get(PAGE).status_code == 302


# --- the signing page (Step 3) ----------------------------------------------

def test_bob_sees_the_approver_rows_he_can_sign(site):
    login(site, 9, "bob")
    r = site.client.get(PAGE)
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    rows = _rows(html)
    assert CAN_SIGN in rows["SOP-002-approver-1"]
    assert CAN_SIGN in rows["QM-001-approver-1"]
    assert rows["SOP-002-author-1"].endswith(
        "You do not hold the Author role for sop documents.")
    assert html.count(CAN_SIGN) == 2
    assert "Approval: &ldquo;I approve this document for use.&rdquo;" in html
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]


def test_rows_you_can_sign_come_first(site):
    login(site, 11, "dave")  # Dave approves SOPs only
    html = site.client.get(PAGE).get_data(as_text=True)
    assert html.index('id="SOP-002"') < html.index('id="QM-001"')
    rows = _rows(html)
    assert CAN_SIGN in rows["SOP-002-approver-1"]
    assert "You do not hold the Approver role for qm documents" in \
        rows["QM-001-approver-1"]


def test_someone_without_roles_sees_why(site):
    login(site, 12, "mallory")
    html = site.client.get(PAGE).get_data(as_text=True)
    assert CAN_SIGN not in html
    assert "There is nothing here for you to sign." in html


def test_someone_not_in_the_registry_is_told_so(site):
    login(site, 99, "visitor")
    html = site.client.get(PAGE).get_data(as_text=True)
    assert "You are not in the signer registry, so you cannot sign." in html
    assert "You are not in the signer registry." in _rows(html)[
        "SOP-002-approver-1"]


def test_a_pull_request_from_a_fork_says_what_to_do(site):
    site.fake.pulls[1]["head"]["repo"]["full_name"] = "alice/obs-qms"
    login(site, 9, "bob")
    html = unescape(" ".join(
        site.client.get(PAGE).get_data(as_text=True).split()))
    assert ("This pull request's changes are on a branch of a fork "
            "(alice/obs-qms), so they cannot be signed.") in html
    assert f"it can only do that on a branch of {FULL}." in html
    assert 'name="row"' not in html


def test_a_signed_row_shows_who_and_when(site):
    h = site
    h.demo.sign(SOP_002, "p-bob", "Approver")
    h.push_tags()
    h.worker.check_pull(FULL, 1)  # the worker fetches the new tags
    login(h, 9, "bob")
    rows = _rows(h.client.get(PAGE).get_data(as_text=True))
    assert re.fullmatch(r"Approver Approval: .* Signed by Bob Jones \(you\), "
                        r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC",
                        rows["SOP-002-approver-1"])
    assert CAN_SIGN in rows["QM-001-approver-1"]


def test_the_document_is_shown_with_raw_html_as_text(site):
    h = site
    text = controlled_text(SOP_002).replace(
        "## 1.0 PURPOSE", "<script>alert(1)</script>\n\n## 1.0 PURPOSE", 1)
    h.demo.commit({SOP_002: text}, "Script")
    h.open_pull(1)
    login(h, 9, "bob")
    html = h.client.get(PAGE).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<h2>1.0 PURPOSE</h2>" in html


def test_images_come_from_the_mirror_by_blob(site):
    h = site
    login(h, 9, "bob")
    html = h.client.get(PAGE).get_data(as_text=True)
    src = re.search(r'<img src="([^"]+)"', html)[1].replace("&amp;", "&")
    r = h.client.get(src)
    assert r.status_code == 200
    assert r.headers["Content-Type"] == "image/png"
    assert "sandbox" in r.headers["Content-Security-Policy"]
    assert r.data == (FIXTURES / "obs-qms/media/qm-fig1.png").read_bytes()


def test_the_blob_view_refuses_non_blobs(site):
    login(site, 9, "bob")
    head = site.demo.head
    assert site.client.get(f"/r/{FULL}/blob/{head}?path=x.png"
                           ).status_code == 404
    assert site.client.get(f"/r/{FULL}/blob/../../etc?path=x.png"
                           ).status_code == 404


def test_the_blob_view_renders_markdown(site):
    login(site, 9, "bob")
    site.client.get(PAGE)  # fetches the pull request into the mirror
    blob = site.demo.blob(SOP_002)
    r = site.client.get(f"/r/{FULL}/blob/{blob}?path={SOP_002}")
    assert r.status_code == 200
    assert "<h2>1.0 PURPOSE</h2>" in r.get_data(as_text=True)


def test_invisible_characters_are_marked_on_the_page(site):
    h = site
    text = controlled_text(SOP_002).replace("## 1.0 PURPOSE",
                                            "## 1.0 PUR\u200bPOSE", 1)
    h.demo.commit({SOP_002: text}, "Zero width")
    h.open_pull(1)
    login(h, 9, "bob")
    html = h.client.get(PAGE).get_data(as_text=True)
    assert "This document contains 1 invisible character, marked" in \
        " ".join(html.split())
    assert ('PUR<mark class="hidden-char" title="ZERO WIDTH SPACE">U+200B'
            "</mark>POSE") in html


def test_a_closed_pull_request_has_nothing_to_sign(site):
    site.fake.pulls[1]["state"] = "closed"
    login(site, 9, "bob")
    html = site.client.get(PAGE).get_data(as_text=True)
    assert "nothing to sign" in html


def test_the_status_link_leads_to_the_page(site):
    login(site, 9, "bob")
    r = site.client.get(f"/status/{FULL}/pulls/1")
    assert r.status_code == 302 and r.headers["Location"] == PAGE


def test_an_id_token_that_does_not_check_out_is_a_failed_login(
        site, monkeypatch):
    from joserfc.errors import InvalidClaimError
    oauth = site.app.extensions["authlib.integrations.flask_client"]

    def refuse(**kw):
        raise InvalidClaimError("iss")

    monkeypatch.setattr(oauth.forgejo, "authorize_access_token", refuse)
    site.client.get(f"/login?next={PAGE}")
    r = site.client.get("/auth/forgejo/callback?code=c&state=s")
    assert r.status_code == 400
    assert "Login failed" in r.get_data(as_text=True)
    assert site.client.get(PAGE).status_code == 302


def test_the_page_shows_the_canonical_form(site):
    h = site
    text = controlled_text(SOP_002).replace(
        "| Approver |  |  |", "| Approver | Typed Name | typed date |", 1)
    h.demo.commit({SOP_002: text}, "Typed into the table")
    h.open_pull(1)
    login(h, 9, "bob")
    html = h.client.get(PAGE).get_data(as_text=True)
    assert "Typed Name" not in html  # the cells are blank in what is signed


def test_registry_changes_are_shown_as_source(site):
    h = site
    reg = (h.demo.path / ".qms/signers.yaml").read_text()
    h.demo.commit({".qms/signers.yaml": reg + "# a comment​\n"}, "Reg")
    h.open_pull(1)
    login(h, 10, "carol")
    html = h.client.get(PAGE).get_data(as_text=True)
    assert 'id="QMS-SIGNERS"' in html
    assert "# a comment" in html
    assert "This document contains 1 invisible character" in \
        " ".join(html.split())
    section = html.split('id="QMS-SIGNERS"')[1].split("<section")[0]
    assert '<div class="rendered">' not in section
    assert '<pre class="source">' in section
