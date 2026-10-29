"""M4 end to end, against the native demo's real Forgejo and TSA: the
"Forgejo password" method from the signing page to the merge (design plan,
Steps 1 to 8).

The demo people log in through Keycloak and have no Forgejo password, so
this test makes its own organization, repository and people with local
accounts, runs its own qms-signer web app on a free port, and removes all
of it afterwards.  It needs native mode with env.sh's variables:

    source demo/native/env.sh
    QMS_DEMO=native .venv/bin/python -m pytest -q tests/e2e -m demo
"""

import base64
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml
from werkzeug.serving import make_server

from qms_signer.cli.verify_main import main as qms_verify
from qms_signer.core.gitio import Repo
from qms_signer.core.trust import pins_at
from qms_signer.service import audit, fillcommit
from qms_signer.service.app import create_app
from qms_signer.service.config import (Auth, Config, Notify, RepoConfig,
                                       Signing)
from qms_signer.service.reconcile import evaluate_pull
from qms_signer.service.worker import Service, Worker

from tests.support.browser import browser, forgejo_authorize_if_asked
from tests.support.demo import POLICY, SOP_002, controlled_text
from tests.support.demo_env import FORGEJO, MODE, needs_demo
from tests.support.forgejo_local import Admin, enroll_totp, totp, web_login

pytestmark = [*needs_demo, pytest.mark.skipif(
    MODE != "native" or "QMS_STATE_DIR" not in os.environ,
    reason="needs native mode with demo/native/env.sh sourced")]

ROLES = {"author": "Author", "approver": "Approver",
         "qa": "QA Representative"}


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _git(cwd, *args, auth=None):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Test",
               GIT_AUTHOR_EMAIL="test@demo.localhost",
               GIT_COMMITTER_NAME="Test",
               GIT_COMMITTER_EMAIL="test@demo.localhost")
    if auth:
        basic = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                   GIT_CONFIG_VALUE_0=f"Authorization: Basic {basic}")
    return subprocess.run(["git", "-C", str(cwd), *args], env=env,
                          check=True, capture_output=True
                          ).stdout.decode().strip()


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("m4")
    env = os.environ
    state = Path(env["QMS_STATE_DIR"])
    admin = Admin(FORGEJO, (env.get("QMS_ADMIN_USER", "qms-admin"),
                            env.get("QMS_ADMIN_PASSWORD", "qms-admin-demo-1")))
    suffix = secrets.token_hex(3)
    org, repo = f"m4-{suffix}", "qms"
    full = f"{org}/{repo}"
    people = {}
    for key in ROLES:
        name = f"m4-{key}-{suffix}"
        pw = f"{name}-Pw-1"
        user = admin.api("POST", "/admin/users", {
            "username": name, "email": f"{name}@demo.localhost",
            "password": pw, "must_change_password": False})
        token = admin.api("POST", f"/users/{name}/tokens",
                          {"name": "m4", "scopes": ["all"]},
                          auth=(name, pw))["sha1"]
        people[key] = SimpleNamespace(name=name, pw=pw, id=user["id"],
                                      token=token, totp=None)
    port = _free_port()
    signer_url = f"http://127.0.0.1:{port}"
    app = None
    try:
        admin.api("POST", "/orgs", {"username": org})
        admin.api("POST", f"/orgs/{org}/repos", {
            "name": repo, "default_branch": "main", "private": True})
        for team, members in (("writers", ["author", "approver"]),
                              ("qa", ["qa"]), ("bots", None)):
            t = admin.api("POST", f"/orgs/{org}/teams", {
                "name": team, "permission": "write",
                "units": ["repo.code", "repo.pulls", "repo.issues"]})
            for m in (["qms-bot"] if members is None
                      else [people[k].name for k in members]):
                admin.api("PUT", f"/teams/{t['id']}/members/{m}")
            admin.api("PUT", f"/teams/{t['id']}/repos/{org}/{repo}")

        # The genesis commit: the .qms/ files only.
        key = tmp / "service-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                        "qms-signing-service", "-f", str(key)], check=True)
        pub = " ".join(key.with_name("service-key.pub").read_text()
                       .split()[:2])
        policy = dict(POLICY, methods_allowed=["forgejo"],
                      kinds={"sop": POLICY["kinds"]["sop"]},
                      min_roles={"sop": {"QA Representative": 1},
                                 "qms-config": {"QA Representative": 1}})
        registry = {"version": 1, "people": [{
            "id": f"p-{k}", "legal_name": f"M4 {ROLES[k]}",
            "email": f"{p.name}@demo.localhost",
            "forge": {"user_id": p.id, "username": p.name},
            "roles": [{"role": ROLES[k], "kinds": ["sop"]}],
            "valid_from": "2026-01-01T00:00:00Z"} for k, p in people.items()]}
        work = tmp / "work"
        work.mkdir()
        _git(work, "init", "-q", "-b", "main")
        (work / ".qms").mkdir()
        (work / ".qms/policy.yaml").write_text(yaml.safe_dump(
            policy, sort_keys=False))
        (work / ".qms/signers.yaml").write_text(yaml.safe_dump(
            registry, sort_keys=False))
        (work / ".qms/allowed_signers").write_text(
            f'qms-signing-service namespaces="git",'
            f'valid-after="20260101000000Z" {pub}\n')
        (work / ".qms/tsa-roots.pem").write_bytes(
            Path(env["QMS_TSA_ROOT"]).read_bytes())
        _git(work, "add", "-A")
        _git(work, "commit", "-q", "-m", "Genesis")
        remote = f"{FORGEJO}/{full}.git"
        _git(work, "push", "-q", remote, "main", auth=admin.auth)
        pins = pins_at(Repo(work), "HEAD")

        base = f"/repos/{full}"
        for pattern in ("sig/*", "ts/*"):
            admin.api("POST", f"{base}/tag_protections", {
                "name_pattern": pattern, "whitelist_usernames": ["qms-bot"]})
        admin.api("POST", f"{base}/branch_protections", {
            "rule_name": "main", "enable_push": False,
            "enable_status_check": True,
            "status_check_contexts": ["qms/signatures"],
            "block_on_outdated_branch": True, "apply_to_admins": True,
            "enable_merge_whitelist": True, "merge_whitelist_teams": ["qa"]})
        app = admin.api("POST", "/user/applications/oauth2", {
            "name": f"qms-signer-{org}", "confidential_client": True,
            "redirect_uris": [f"{signer_url}/auth/forgejo/callback"]})

        cfg = Config(
            base_url=signer_url, state_dir=tmp / "state",
            secret_key=secrets.token_hex(16),
            cookie_name="qms_signer_m4", forgejo_url=FORGEJO,
            forgejo_internal=FORGEJO, bot_user="qms-bot",
            bot_token=(state / "forgejo-bot-token").read_text().strip(),
            webhook_secret="unused", oauth2_client_id=app["client_id"],
            oauth2_client_secret=app["client_secret"],
            repos={full: RepoConfig(full, "main", pins)},
            notify=Notify(smtp_host=env["QMS_SMTP_HOST"],
                          smtp_port=int(env["QMS_SMTP_PORT"]),
                          sender="qms-signer@demo.localhost",
                          qa=[f"{people['qa'].name}@demo.localhost"],
                          security=["security@demo.localhost"]),
            auth=Auth(enabled=["forgejo"]),
            signing=Signing(key_file=key,
                            tagger="qms-signer <qms-signer@demo.localhost>"),
            tsa_urls=[env["QMS_TSA_URL"]])
        svc = Service(cfg)
        server = make_server("127.0.0.1", port, create_app(cfg, svc),
                             threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield SimpleNamespace(admin=admin, org=org, full=full, people=people,
                              signer=signer_url, svc=svc, worker=Worker(svc),
                              pins=pins, work=work, remote=remote, tmp=tmp)
        server.shutdown()
    finally:
        if app:
            admin.api("DELETE", f"/user/applications/oauth2/{app['id']}")
        admin.api("DELETE", f"/repos/{full}", ok=(204, 404))
        admin.api("DELETE", f"/orgs/{org}", ok=(204, 404))
        for p in people.values():
            admin.api("DELETE", f"/admin/users/{p.name}?purge=true",
                      ok=(204, 404))


def _status(w, sha):
    combined = w.admin.api("GET", f"/repos/{w.full}/commits/{sha}/status")
    for s in combined.get("statuses") or []:
        if s["context"] == "qms/signatures":
            return s["status"], s["description"]
    return None


def _head(w):
    return w.admin.api("GET", f"/repos/{w.full}/pulls/1")["head"]["sha"]


def _sign(w, key, row, password=None, code=None):
    """A person's whole ceremony, in a browser of their own."""
    p = w.people[key]
    client = browser()
    web_login(client, FORGEJO, p.name, p.pw, p.totp)
    page_url = f"{w.signer}/r/{w.full}/pulls/1"
    page = forgejo_authorize_if_asked(client, client.get(page_url))
    assert str(page.url) == page_url, page.url
    html = page.text
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', html)[1]
    head = re.search(r'name="head" value="([0-9a-f]{40})"', html)[1]
    page = client.post(f"{page_url}/intent", data={
        "csrf_token": csrf, "head": head, "row": [row]})
    assert "You are about to sign" in page.text, page.text[:500]
    link = re.search(r'href="(/intent/[0-9a-f]{64}/forgejo)"', page.text)[1]
    form = client.get(f"{w.signer}{link}")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', form.text)[1]
    return client.post(str(form.url), data={
        "csrf_token": csrf, "username": p.name,
        "password": password or p.pw, "code": code or ""})


def test_the_password_method_from_signing_to_merge(world):
    w = world
    author = w.people["author"]
    # QA uses an authenticator app.
    client = browser()
    web_login(client, FORGEJO, w.people["qa"].name, w.people["qa"].pw)
    w.people["qa"].totp = enroll_totp(client, FORGEJO)

    # Alice opens a pull request adding SOP-002.
    _git(w.work, "checkout", "-q", "-b", "sop-002")
    (w.work / SOP_002).write_text(controlled_text(SOP_002))
    _git(w.work, "add", "-A")
    _git(w.work, "commit", "-q", "-m", "Add SOP-002")
    _git(w.work, "push", "-q", w.remote, "sop-002",
         auth=(author.name, author.token))
    # Forgejo processes a push in the background (as in D1's setup step).
    for _ in range(60):
        if w.admin.api("GET", f"/repos/{w.full}/branches/sop-002",
                       ok=(200, 404)):
            break
        time.sleep(0.5)
    w.admin.api("POST", f"/repos/{w.full}/pulls", {
        "title": "Add SOP-002", "head": "sop-002", "base": "main"},
        sudo=author.name)
    w.worker.sweep(w.full)
    assert _status(w, _head(w)) == ("pending", "0 of 3 signatures")

    # An access token in the password field is refused (the probe).
    r = _sign(w, "author", "SOP-002|Author", password=author.token)
    assert "That is an access token, not your password." in r.text

    # Author, Approver, and QA with an authenticator code.
    for key, row in (("author", "SOP-002|Author"),
                     ("approver", "SOP-002|Approver")):
        r = _sign(w, key, row)
        assert str(r.url).endswith("/receipt"), r.text[:500]
    qa = w.people["qa"]
    r = _sign(w, "qa", "SOP-002|QA Representative", code=totp(qa.totp))
    assert str(r.url).endswith("/receipt"), r.text[:500]

    tags = [line.split("\t")[1] for line in _git(
        w.work, "ls-remote", "--tags", w.remote,
        auth=(author.name, author.token)).splitlines()
        if not line.endswith("^{}")]
    assert len([t for t in tags if t.startswith("refs/tags/sig/")]) == 3
    assert len([t for t in tags if t.startswith("refs/tags/ts/")]) == 3

    # A writer cannot push a signature tag of their own (protected tags).
    _git(w.work, "tag", "sig/SOP-002/fake/author/p-author")
    with pytest.raises(subprocess.CalledProcessError):
        _git(w.work, "push", "-q", w.remote,
             "refs/tags/sig/SOP-002/fake/author/p-author",
             auth=(author.name, author.token))

    # The author pushes just before the bot's fill commit: the bot's push
    # is refused, and the next check fills on top of the author's commit.
    mirror = w.svc.mirrors[w.full]
    mirror.fetch_pull(1)
    mirror.sync_tags()
    stale = evaluate_pull(mirror, 1, mirror.pull_head(1))
    (w.work / "README.md").write_text("Notes\n")
    _git(w.work, "add", "-A")
    _git(w.work, "commit", "-q", "-m", "Notes")
    _git(w.work, "push", "-q", w.remote, "sop-002",
         auth=(author.name, author.token))
    assert fillcommit.fill(mirror, stale, "sop-002",
                           "qms-signer <qms-signer@demo.localhost>") is None
    # Forgejo moves the pull request's head a moment after a push, so the
    # first check may still see the old head; the sweep checks again.
    for _ in range(20):
        state = w.worker.check_pull(w.full, 1)
        if state.state == "success":
            break
        time.sleep(0.5)
    assert state.state == "success"
    for _ in range(20):
        head = _head(w)
        if head == state.head:
            break
        time.sleep(0.5)
    assert _status(w, head) == ("success",
                                "All 3 signatures; tables filled in")

    # Only QA may merge; then the check of main finds nothing wrong.
    # Forgejo checks mergeability in the background after each push, and
    # asks to "try again later" until it has.
    for _ in range(40):
        if w.admin.api("GET", f"/repos/{w.full}/pulls/1").get("mergeable"):
            break
        time.sleep(0.5)
    approver = w.people["approver"]
    r = httpx.post(f"{FORGEJO}/api/v1/repos/{w.full}/pulls/1/merge",
                   json={"Do": "merge"},
                   headers={"Authorization": f"token {approver.token}"})
    assert r.status_code == 405 and "not allowed to merge" in r.text, r.text
    for _ in range(40):
        r = httpx.post(f"{FORGEJO}/api/v1/repos/{w.full}/pulls/1/merge",
                       json={"Do": "merge"},
                       headers={"Authorization": f"token {qa.token}"})
        if r.status_code != 405 or "try again later" not in r.text:
            break
        time.sleep(0.5)
    assert r.status_code == 200, r.text
    assert w.worker.check_branch(w.full) == ([], [])

    # Anyone can check main from a fresh clone with the genesis pins.
    clone = w.tmp / "clone"
    subprocess.run(["git", "clone", "-q", w.remote, str(clone)], check=True,
                   env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull,
                            GIT_CONFIG_COUNT="1",
                            GIT_CONFIG_KEY_0="http.extraHeader",
                            GIT_CONFIG_VALUE_0="Authorization: token "
                            + qa.token))
    pins = w.tmp / "pins.toml"
    pins.write_text(w.pins.to_toml())
    assert qms_verify(["--repo", str(clone), "--pins", str(pins), "ref",
                       "origin/main"]) == 0
    problems, count, _ = audit.verify(w.svc.connect())
    assert problems == [] and count >= 8


def test_a_receipt_reaches_the_inbox(world):
    """The receipts of the test above, in Mailpit."""
    mailpit = os.environ["QMS_MAILPIT_URL"]
    messages = httpx.get(f"{mailpit}/api/v1/search",
                         params={"query": world.people["qa"].name}).json()
    subjects = [m["Subject"] for m in messages["messages"]]
    assert "qms-signer: receipt for 1 signature" in subjects
