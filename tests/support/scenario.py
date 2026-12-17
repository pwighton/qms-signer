"""What people do in the demo, for the end-to-end tests: sign, revise a
document, merge, and read what the bot and the service said."""

import base64
import os
import re
import subprocess
import time

import httpx
import pytest

from qms_signer.cli.verify_main import main as qms_verify

from tests.support.browser import (browser, forgejo_authorize_if_asked,
                                   forgejo_login_via_keycloak,
                                   keycloak_login, post_saml_response)
from tests.support.demo_env import (FORGEJO, MAILPIT, MODE, REPO, ROOT,
                                    SIGNER, pins_path)
from tests.support.forgejo_local import Admin


@pytest.fixture(scope="module")
def admin():
    # Bob signs by SAML, and these tests run qms-verify here, which checks a
    # SAML login with xmlsec1.  Said before anything is signed, so the demo
    # stays fresh.
    from tests.support.fake_saml import xmlsec_binary
    if not xmlsec_binary():
        pytest.fail("these tests verify SAML logins on this machine: "
                    "install xmlsec1 (or set QMS_XMLSEC1) and run again")
    return Admin(FORGEJO, (os.environ.get("QMS_ADMIN_USER", "qms-admin"),
                           os.environ.get("QMS_ADMIN_PASSWORD",
                                          "qms-admin-demo")))


def wait_for(what, check, timeout=120):
    end = time.time() + timeout
    while True:
        value = check()
        if value:
            return value
        if time.time() > end:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(2)


def bot_comment(admin, number):
    comments = admin.api("GET", f"/repos/{REPO}/issues/{number}/comments")
    bodies = [c["body"] for c in comments if c["user"]["login"] == "qms-bot"]
    return bodies[-1] if bodies else ""


def status(admin, number):
    head = admin.api("GET", f"/repos/{REPO}/pulls/{number}")["head"]["sha"]
    combined = admin.api("GET", f"/repos/{REPO}/commits/{head}/status")
    for s in combined.get("statuses") or []:
        if s["context"] == "qms/signatures":
            return s["status"], s["description"]
    return None


def forced_login(name, number, role, method="oidc", client=None):
    """A person ticks every row of `role` they can sign and clicks Sign,
    then a login method.  Returns (the browser, Keycloak's login page, the
    number of rows)."""
    if client is None:
        client = browser()
        forgejo_login_via_keycloak(client, FORGEJO, name, f"{name}-demo")
    page_url = f"{SIGNER}/r/{REPO}/pulls/{number}"
    page = forgejo_authorize_if_asked(client, client.get(page_url))
    assert str(page.url) == page_url, page.url
    rows = [v for v in re.findall(r'name="row" value="([^"]+)"', page.text)
            if v.endswith(f"|{role}")]
    assert rows, f"{name} has no {role} rows to sign"
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]
    head = re.search(r'name="head" value="([0-9a-f]{40})"', page.text)[1]
    r = client.post(f"{page_url}/intent", data={
        "csrf_token": csrf, "head": head, "row": rows})
    assert "You are about to sign" in r.text, r.text[:500]
    link = re.search(rf'href="(/intent/[0-9a-f]{{64}}/{method})"', r.text)[1]
    r = client.get(f"{SIGNER}{link}")
    # The forced login: Keycloak asks again although the session is open.
    assert "kc-form-login" in r.text, f"no forced login: {r.url}"
    return client, r, len(rows)


def sign(name, number, role, method="oidc"):
    """A person ticks every row of `role` they can sign and signs, logging
    in to Keycloak again by `method`.  Returns the receipt page."""
    client, r, count = forced_login(name, number, role, method)
    r = keycloak_login(client, r, name, f"{name}-demo")
    if method == "saml":
        r = post_saml_response(client, r)
    assert str(r.url).endswith("/receipt"), r.text[:800]
    return r, count


def merge_as(admin, user, number, style="merge"):
    for _ in range(60):
        r = httpx.post(f"{FORGEJO}/api/v1/repos/{REPO}/pulls/{number}/merge",
                       json={"Do": style}, auth=admin.auth,
                       headers={"Sudo": user}, timeout=30)
        if r.status_code != 405 or "try again later" not in r.text:
            return r
        time.sleep(1)
    return r


def revise(admin, path, branch, note, change):
    """Alice makes revision 2 of a released document, in Forgejo's editor,
    on a new branch, and opens a pull request; returns its number."""
    url = f"/repos/{REPO}/contents/{path}"
    current = admin.api("GET", f"{url}?ref=main")
    text = base64.b64decode(current["content"]).decode()
    text = text.replace("- Revision: 1", "- Revision: 2", 1)
    text = re.sub(r"- Effective date: \S+", "- Effective date: 2026-12-01",
                  text, count=1)
    text = text.replace(
        "|  |  |  | Initial release |  |",
        "|  |  |  | Initial release |  |\n"
        f"| 2 | 2026-12-01 | Alice Smith | {note} | No |", 1)
    admin.api("PUT", url, {
        "branch": "main", "new_branch": branch, "sha": current["sha"],
        "message": f"{path[:7]} revision 2",
        "content": base64.b64encode(change(text).encode()).decode()},
        sudo="alice")
    pr = admin.api("POST", f"/repos/{REPO}/pulls", {
        "title": f"{path[:7]} revision 2", "head": branch, "base": "main"},
        sudo="alice")
    return pr["number"]


def main_commit(admin):
    sha = admin.api("GET", f"/repos/{REPO}/branches/main")["commit"]["id"]
    return admin.api("GET", f"/repos/{REPO}/git/commits/{sha}")


def verify_main(tmp_path, capsys):
    clone = tmp_path / "obs-qms"
    subprocess.run(["git", "clone", "-q", f"{FORGEJO}/{REPO}.git",
                    str(clone)], check=True)
    code = qms_verify(["--repo", str(clone), "--pins", str(pins_path()),
                       "ref", "origin/main"])
    return code, capsys.readouterr().out, clone


def emails(subject):
    """The emails Mailpit caught whose subject holds these words, newest
    first, each with its text (`Text`) and recipients (`To`)."""
    found = httpx.get(f"{MAILPIT}/api/v1/search",
                      params={"query": f'subject:"{subject}"'},
                      timeout=30).json()["messages"]
    return [httpx.get(f"{MAILPIT}/api/v1/message/{m['ID']}",
                      timeout=30).json() for m in found]


def demo_script(name, *args):
    """Runs one of demo/scripts against the demo under test; returns what
    it printed."""
    run = subprocess.run([str(ROOT / "demo/scripts" / name), *args],
                         env={**os.environ, "QMS_DEMO": MODE},
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    return run.stdout
