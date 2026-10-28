"""Phase 0, items 3 and 4: the Forgejo facts the design plan depends on.

Usage: forgejo_facts.py <forgejo base> <admin user> <admin password>
                        <sqlite db path> <webhook listen IP>

Run against a fresh Forgejo with only the site admin.  Creates users, an
organization and a repository, then checks each fact and prints PASS or
FAIL.  "INFO" lines record behaviour the plan needs to know about.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests
from bs4 import BeautifulSoup

ORG, REPO = "demo-institute", "obs-qms"
SOP = Path("/home/paul/paul/bu/claude/obs-qms/"
           "SOP-002--Document_and_Records_Controls_Procedure.md")
HOOK_SECRET = "phase0-hook-secret"
failures = 0


def report(ok, name, detail=""):
    global failures
    if ok is None:
        tag = "INFO"
    else:
        tag = "PASS" if ok else "FAIL"
        failures += 0 if ok else 1
    print(f"{tag}  {name}{'  ' + str(detail) if detail else ''}", flush=True)


class Forgejo:
    def __init__(self, base, admin):
        self.base = base
        self.admin = admin
        self.pw = {}
        self.tokens = {}

    def api(self, method, path, auth=None, **kw):
        auth = auth or self.admin
        if isinstance(auth, str):  # a user name: use their token
            kw.setdefault("headers", {})["Authorization"] = (
                f"token {self.tokens[auth]}")
            auth = None
        return requests.request(method, f"{self.base}/api/v1{path}",
                                auth=auth, timeout=30, **kw)

    def user(self, name):
        pw = f"{name}-forgejo-1"
        r = self.api("POST", "/admin/users", json={
            "username": name, "email": f"{name}@demo.localhost",
            "password": pw, "must_change_password": False})
        assert r.status_code == 201, r.text
        self.pw[name] = pw
        r = self.api("POST", f"/users/{name}/tokens", auth=(name, pw),
                     json={"name": "phase0", "scopes": ["all"]})
        assert r.status_code == 201, r.text
        self.tokens[name] = r.json()["sha1"]
        return r


class Git:
    def __init__(self, forgejo, user, workdir):
        self.f, self.user, self.dir = forgejo, user, workdir
        cred = base64.b64encode(
            f"{user}:{forgejo.tokens[user]}".encode()).decode()
        self.auth = ["-c", f"http.extraHeader=Authorization: Basic {cred}"]

    def __call__(self, *args, check=True):
        r = subprocess.run(
            ["git", "-C", str(self.dir), *self.auth, *args],
            capture_output=True, text=True,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0",
                 "GIT_AUTHOR_NAME": self.user, "GIT_COMMITTER_NAME": self.user,
                 "GIT_AUTHOR_EMAIL": f"{self.user}@demo.localhost",
                 "GIT_COMMITTER_EMAIL": f"{self.user}@demo.localhost"})
        if check and r.returncode:
            raise RuntimeError(f"git {args}: {r.stderr}")
        return r


def clone(f, user, root):
    d = Path(root) / user
    subprocess.run(["git", "init", "-q", "-b", "main", str(d)], check=True)
    g = Git(f, user, d)
    g("remote", "add", "origin", f"{f.base}/{ORG}/{REPO}.git")
    return g


# --- webhook receiver -----------------------------------------------------

events = []


class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        sig = hmac.new(HOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
        data = json.loads(body)
        events.append({
            "event": self.headers.get("X-Forgejo-Event"),
            "action": data.get("action"),
            "sig_ok": hmac.compare_digest(
                sig, self.headers.get("X-Forgejo-Signature", "")),
            "head": (data.get("pull_request") or {}).get("head", {}).get(
                "sha"),
        })
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


def wait_event(pred, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        for e in events:
            if pred(e):
                return e
        time.sleep(0.5)
    return None


# --- TOTP -------------------------------------------------------------------

def totp(secret, at=None):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


def csrf_field(soup):
    """Forgejo 16 forms carry no _csrf field; older versions do."""
    field = soup.find("input", attrs={"name": "_csrf"})
    return {"_csrf": field["value"]} if field else {}


def web_login(base, user, pw):
    s = requests.Session()
    page = s.get(f"{base}/user/login", timeout=10)
    r = s.post(f"{base}/user/login", data={
        **csrf_field(BeautifulSoup(page.text, "html.parser")),
        "user_name": user, "password": pw}, timeout=10,
        allow_redirects=False)
    assert r.status_code in (302, 303), r.status_code
    return s


def enroll_totp(base, user, pw):
    s = web_login(base, user, pw)
    page = s.get(f"{base}/user/settings/security/two_factor/enroll",
                 timeout=10)
    soup = BeautifulSoup(page.text, "html.parser")
    secret = soup.find("img", src=re.compile("^data:image"))["alt"]
    r = s.post(f"{base}/user/settings/security/two_factor/enroll",
               data={**csrf_field(soup), "passcode": totp(secret)},
               timeout=10, allow_redirects=False)
    assert r.status_code in (302, 303), r.status_code
    return secret


# --- the checks -----------------------------------------------------------

def main():
    base, admin_user, admin_pw, db_path, hook_ip = sys.argv[1:6]
    f = Forgejo(base, (admin_user, admin_pw))
    work = Path(tempfile.mkdtemp(prefix="phase0-forgejo-"))

    for name in ("bob", "carol", "dave", "mallory", "qms-bot"):
        f.user(name)
    f.tokens[admin_user] = f.api(
        "POST", f"/users/{admin_user}/tokens",
        json={"name": "phase0", "scopes": ["all"]}).json()["sha1"]
    assert f.api("POST", "/orgs", json={"username": ORG}).status_code == 201
    teams = {}
    for team, members in (("writers", ["bob", "dave", "mallory", "qms-bot"]),
                          ("qa", ["carol"])):
        r = f.api("POST", f"/orgs/{ORG}/teams", json={
            "name": team, "permission": "write",
            "includes_all_repositories": True,
            "units": ["repo.code", "repo.pulls", "repo.issues"]})
        assert r.status_code == 201, r.text
        teams[team] = r.json()["id"]
        for m in members:
            f.api("PUT", f"/teams/{teams[team]}/members/{m}")
    r = f.api("POST", f"/orgs/{ORG}/repos",
              json={"name": REPO, "default_branch": "main"})
    assert r.status_code == 201, r.text

    srv = ThreadingHTTPServer((hook_ip, 8999), Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    r = f.api("POST", f"/repos/{ORG}/{REPO}/hooks", json={
        "type": "forgejo", "active": True,
        "config": {"url": f"http://{hook_ip}:8999/hook",
                   "content_type": "json", "secret": HOOK_SECRET},
        "events": ["push", "pull_request", "pull_request_sync"]})
    report(r.status_code == 201, "webhook to a private address created",
           r.status_code)

    # main: README and SOP-002, pushed by the bot.
    bot = clone(f, "qms-bot", work)
    (bot.dir / "README.md").write_text("# Demo\n")
    (bot.dir / SOP.name).write_text(SOP.read_text())
    bot("add", ".")
    bot("commit", "-q", "-m", "Initial")
    bot("push", "-q", "origin", "main")
    report(wait_event(lambda e: e["event"] == "push") is not None,
           "push webhook delivered to a private address")
    report(all(e["sig_ok"] for e in events), "webhook HMAC signature checks")

    # --- 3a: blob tags ------------------------------------------------------
    blob = bot("rev-parse", f"HEAD:{SOP.name}").stdout.strip()
    sig_tag = f"sig/SOP-002/{blob}/approver/p-bob"
    bot("tag", "-a", "-m", "QMS-Signature: 1", sig_tag, blob)
    r = bot("push", "origin", f"refs/tags/{sig_tag}", check=False)
    report(r.returncode == 0, "blob tag accepted", r.stderr.strip()[-200:])
    bot("tag", "-a", "-m", "anchor", "audit/2026-10-28", "HEAD")
    bot("push", "-q", "origin", "refs/tags/audit/2026-10-28")
    tags = {t["name"]: t for t in f.api(
        "GET", f"/repos/{ORG}/{REPO}/tags").json()}
    report(None, "API tag list (GET /tags) includes the blob tag",
           f"{sig_tag in tags}; its commit field: "
           f"{tags.get(sig_tag, {}).get('commit')}")
    web = requests.get(f"{base}/{ORG}/{REPO}/tags", timeout=10).text
    report("sig/SOP-002" not in web, "blob tag absent from the web tag page")
    refs = f.api("GET", f"/repos/{ORG}/{REPO}/git/refs/tags/sig").json()
    refs = refs if isinstance(refs, list) else [refs]
    report(any(x["ref"] == f"refs/tags/{sig_tag}" for x in refs),
           "/git/refs lists the blob tag")
    tag_obj = bot("rev-parse", sig_tag).stdout.strip()
    r = f.api("GET", f"/repos/{ORG}/{REPO}/git/tags/{tag_obj}")
    report(None, "GET /git/tags/<sha> for a blob tag", r.status_code)

    # --- 3b: protected tags -------------------------------------------------
    prot = {}
    for pat in ("sig/*", "ts/*", "audit/*"):
        r = f.api("POST", f"/repos/{ORG}/{REPO}/tag_protections",
                  json={"name_pattern": pat,
                        "whitelist_usernames": ["qms-bot"]})
        assert r.status_code == 201, r.text
        prot[pat] = r.json()["id"]
    mal = clone(f, "mallory", work)
    mal("fetch", "-q", "origin", "main", "+refs/tags/*:refs/tags/*")
    mal("tag", "-a", "-m", "fake", "sig/SOP-002/x/approver/p-mallory",
        "FETCH_HEAD")
    r = mal("push", "origin", "refs/tags/sig/SOP-002/x/approver/p-mallory",
            check=False)
    report(r.returncode != 0, "writer cannot create a nested sig/ tag",
           r.stderr.strip().splitlines()[-1:] if r.stderr else "")
    r = mal("push", "origin", f":refs/tags/{sig_tag}", check=False)
    report(r.returncode != 0, "writer cannot delete a sig/ tag")
    bot("tag", "-a", "-m", "QMS-Signature: 1",
        f"sig/SOP-002/{blob}/qa-representative/p-carol", blob)
    r = bot("push", "origin",
            f"refs/tags/sig/SOP-002/{blob}/qa-representative/p-carol",
            check=False)
    report(r.returncode == 0, "the bot can create a sig/ tag")
    adm = clone(f, admin_user, work)
    r = adm("push", "origin", f":refs/tags/{sig_tag}", check=False)
    report(r.returncode != 0,
           "site admin (not allowlisted) cannot delete it by git push")
    r = f.api("DELETE", f"/repos/{ORG}/{REPO}/tags/{sig_tag}")
    report(None, "site admin DELETE /tags/<blob tag> via the API",
           f"{r.status_code} {r.text[:120]}")
    f.api("DELETE", f"/repos/{ORG}/{REPO}/tag_protections/{prot['sig/*']}")
    r = adm("push", "origin", f":refs/tags/{sig_tag}", check=False)
    report(r.returncode == 0,
           "after lifting the protection, the site admin can delete it")
    r = f.api("POST", f"/repos/{ORG}/{REPO}/tag_protections",
              json={"name_pattern": "sig/*",
                    "whitelist_usernames": ["qms-bot"]})
    prot["sig/*"] = r.json()["id"]
    r = bot("push", "origin", f"refs/tags/{sig_tag}", check=False)
    report(r.returncode == 0, "the bot can push the deleted tag back")

    # --- pull request, bot push, sync webhook -------------------------------
    bobg = clone(f, "bob", work)
    bobg("fetch", "-q", "origin", "main")
    bobg("checkout", "-q", "-b", "rev-1", "FETCH_HEAD")
    p = bobg.dir / SOP.name
    p.write_text(p.read_text().replace("systematic approach",
                                       "systematic, documented approach"))
    bobg("commit", "-q", "-am", "Revise SOP-002")
    bobg("push", "-q", "origin", "rev-1")
    r = f.api("POST", f"/repos/{ORG}/{REPO}/pulls", auth="bob", json={
        "head": "rev-1", "base": "main", "title": "Revise SOP-002"})
    assert r.status_code == 201, r.text
    pr = r.json()["number"]
    report(wait_event(lambda e: e["event"] == "pull_request"
                      and e["action"] == "opened") is not None,
           "pull_request opened webhook")

    bot("fetch", "-q", "origin", "rev-1")
    bot("checkout", "-q", "-b", "rev-1", "FETCH_HEAD")
    (bot.dir / SOP.name).write_text(
        (bot.dir / SOP.name).read_text() + "\n")
    bot("commit", "-q", "-am", "Fill Approvals tables")
    r = bot("push", "origin", "rev-1", check=False)
    report(r.returncode == 0, "the bot can push to a PR branch")
    head = bot("rev-parse", "HEAD").stdout.strip()
    report(wait_event(lambda e: e["event"] == "pull_request"
                      and e["action"] == "synchronized"
                      and e["head"] == head) is not None,
           "pull_request synchronized webhook for the bot's push")

    # --- 3d/3e: status gate, outdated branch, merge allowlist ---------------
    r = f.api("POST", f"/repos/{ORG}/{REPO}/branch_protections", json={
        "rule_name": "main", "enable_push": True,
        "enable_push_whitelist": True,
        "push_whitelist_usernames": [admin_user],
        "enable_status_check": True,
        "status_check_contexts": ["qms/signatures"],
        "block_on_outdated_branch": True,
        "enable_merge_whitelist": True, "merge_whitelist_teams": ["qa"]})
    assert r.status_code == 201, r.text

    def status(sha, state):
        r = f.api("POST", f"/repos/{ORG}/{REPO}/statuses/{sha}",
                  auth="qms-bot", json={"state": state,
                                        "context": "qms/signatures",
                                        "description": state})
        assert r.status_code == 201, r.text

    def merge(user, force=False):
        # Wait until Forgejo has finished checking the PR, so a refusal is
        # about protections, not "Please try again later".
        for _ in range(40):
            got = f.api("GET", f"/repos/{ORG}/{REPO}/pulls/{pr}").json()
            if got.get("mergeable") or got.get("merged"):
                break
            time.sleep(0.5)
        body = {"Do": "merge"}
        if force:
            body["force_merge"] = True
        r = f.api("POST", f"/repos/{ORG}/{REPO}/pulls/{pr}/merge",
                  auth=user, json=body)
        return r.status_code, r.text[:160].strip()

    status(head, "pending")
    code, text = merge("carol")
    report(code != 200, "status pending: QA cannot merge", f"{code} {text}")
    status(head, "success")
    code, text = merge("bob")
    report(code != 200, "a writer outside the allowlist cannot merge",
           f"{code} {text}")

    adm("fetch", "-q", "origin", "main")
    adm("checkout", "-q", "-B", "main", "FETCH_HEAD")
    (adm.dir / "README.md").write_text("# Demo\n\nUpdated.\n")
    adm("commit", "-q", "-am", "Update README")
    adm("push", "-q", "origin", "main")
    time.sleep(2)
    code, text = merge("carol")
    report(code != 200, "status success but branch outdated: QA cannot merge",
           f"{code} {text}")
    r = f.api("POST", f"/repos/{ORG}/{REPO}/pulls/{pr}/update",
              auth="qms-bot")
    report(r.status_code == 200, "PR branch updated from main via the API",
           r.status_code)
    time.sleep(2)
    new_head = f.api("GET", f"/repos/{ORG}/{REPO}/pulls/{pr}").json()[
        "head"]["sha"]
    code, text = merge("carol")
    report(code != 200, "new head has no status: QA cannot merge",
           f"{code} {text}")
    status(new_head, "success")
    time.sleep(1)
    code, text = merge("carol")
    report(code == 200, "status success and up to date: QA merges",
           f"{code} {text}")

    # --- 4c: force merge ----------------------------------------------------
    bobg("fetch", "-q", "origin", "main")
    bobg("checkout", "-q", "-b", "rev-2", "FETCH_HEAD")
    p.write_text(p.read_text() + "\nUnsigned change.\n")
    bobg("commit", "-q", "-am", "Unsigned change")
    bobg("push", "-q", "origin", "rev-2")
    pr = f.api("POST", f"/repos/{ORG}/{REPO}/pulls", auth="bob", json={
        "head": "rev-2", "base": "main", "title": "Unsigned"}).json()["number"]
    status(bobg("rev-parse", "HEAD").stdout.strip(), "failure")
    time.sleep(2)
    code, text = merge("carol", force=True)
    report(code != 200, "QA cannot force-merge past a failing status",
           f"{code} {text}")
    code, text = merge(admin_user, force=True)
    report(None, "site admin outside the allowlist, force_merge",
           f"{code} {text}")
    f.api("PUT", f"/teams/{teams['qa']}/members/{admin_user}")
    code, text = merge(admin_user, force=True)
    report(code == 200,
           "site admin in the allowlist can force-merge past a failing status",
           f"{code} {text}")

    # --- 3f: token-as-password probe ---------------------------------------
    def user_get(auth=None, headers=None):
        r = requests.get(f"{base}/api/v1/user", auth=auth,
                         headers=headers or {}, timeout=10)
        return r.status_code, (r.json() if r.status_code == 200 else None)

    pw, tok = f.pw["bob"], f.tokens["bob"]
    code, body = user_get(("bob", pw))
    report(code == 200 and body["login"] == "bob",
           "Basic user:password works", f"source_id={body and body.get('source_id')}")
    code, _ = user_get(("bob@demo.localhost", pw))
    report(None, "Basic with the email address as username", code)
    code, _ = user_get(headers={"Authorization": f"Bearer {pw}"})
    report(code == 401, "Bearer <password> is refused (the probe)", code)
    code, _ = user_get(headers={"Authorization": f"Bearer {tok}"})
    report(code == 200, "Bearer <token> works (what the probe catches)", code)
    code, body = user_get(("bob", tok))
    report(code == 200, "Basic user:<token> is accepted as a password", code)
    code, body = user_get((tok, "x-oauth-basic"))
    report(code == 200, "Basic <token>:x-oauth-basic is accepted", code)
    code, body = user_get((tok, ""))
    report(None, "Basic <token>:<empty>", code)

    secret = enroll_totp(base, "bob", pw)
    code, _ = user_get(("bob", pw))
    report(code == 401, "TOTP enrolled: password without code refused", code)
    code, _ = user_get(("bob", pw), {"X-Forgejo-OTP": totp(secret)})
    report(code == 200, "TOTP enrolled: password with code works", code)
    code, _ = user_get(("bob", tok))
    report(code == 200,
           "TOTP enrolled: a token in the password slot skips TOTP", code)

    # --- 3g: WebAuthn users ---------------------------------------------------
    dave_id = f.api("GET", "/users/dave").json()["id"]
    with sqlite3.connect(db_path) as db:
        db.execute(
            "INSERT INTO webauthn_credential (name, lower_name, user_id, "
            "credential_id, public_key, attestation_type, aaguid, "
            "sign_count, clone_warning, created_unix, updated_unix) "
            "VALUES ('key', 'key', ?, x'01', x'02', 'none', x'00', 0, 0, "
            "0, 0)", (dave_id,))
    code, _ = user_get(("dave", f.pw["dave"]))
    report(code == 401, "a user with a WebAuthn key is refused Basic auth",
           code)

    srv.shutdown()
    print(f"\n{failures} failure(s)")
    return failures


if __name__ == "__main__":
    sys.exit(main())
