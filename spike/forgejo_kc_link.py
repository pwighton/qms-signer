"""Phase 0, item 4: a Keycloak login links to a pre-created Forgejo account.

Usage: forgejo_kc_link.py <forgejo base> <admin user> <admin password>
                          <sqlite db path>

Expects the Keycloak login source "keycloak" to be configured in Forgejo
with [oauth2_client] ACCOUNT_LINKING=auto and USERNAME=preferred_username,
and Keycloak user alice (password alice-demo).
"""

import sqlite3
import sys
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from kc_oidc_check import browser_client, report
import kc_oidc_check

ALICE_SUB = "0a11ce00-0000-4000-8000-000000000001"


def main():
    base, admin_user, admin_pw, db_path = sys.argv[1:5]
    r = requests.post(f"{base}/api/v1/admin/users", auth=(admin_user, admin_pw),
                      json={"username": "alice",
                            "email": "alice@demo.localhost",
                            "password": "unused-local-password-1",
                            "must_change_password": False}, timeout=10)
    if r.status_code == 201:
        alice_id = r.json()["id"]
    else:  # a re-run: alice exists already
        alice_id = requests.get(f"{base}/api/v1/users/alice",
                                timeout=10).json()["id"]

    b = browser_client()
    b.follow_redirects = True
    page = b.get(f"{base}/user/oauth2/keycloak")
    form = BeautifulSoup(page.text, "html.parser").find(
        "form", id="kc-form-login")
    report(form is not None and "keycloak.localhost" in str(page.url),
           "Forgejo sends the browser to Keycloak's public address",
           page.url.host)
    page = b.post(urljoin(str(page.url), form["action"]),
                  data={"username": "alice", "password": "alice-demo",
                        "credentialId": ""})
    report(None, "after the Keycloak login, the browser lands on",
           f"{page.url.path} (HTTP {page.status_code})")
    # Forgejo 16's API does not accept the web session cookie ("token is
    # required"), so check the dashboard's title instead.
    title = BeautifulSoup(page.text, "html.parser").title.get_text(strip=True)
    report(title.startswith("alice - "), "logged in to Forgejo as alice",
           title)
    api = b.get(f"{base}/api/v1/user")
    report(None, "API with the web session cookie", api.status_code)
    with sqlite3.connect(db_path) as db:
        rows = db.execute(
            "SELECT user_id, external_id, provider FROM external_login_user"
        ).fetchall()
    report(any(r[0] == alice_id and r[1] == ALICE_SUB for r in rows),
           "external login row links the Keycloak sub to that account", rows)
    users = requests.get(f"{base}/api/v1/admin/users",
                         auth=(admin_user, admin_pw), timeout=10).json()
    report(not any(u["login"].startswith("alice") and u["id"] != alice_id
                   for u in users),
           "no second account was auto-registered",
           [u["login"] for u in users])
    report(None, "Forgejo cookie names",
           sorted({c.name for c in b.cookies.jar if c.domain.startswith(
               "localhost")}))
    return kc_oidc_check.failures


if __name__ == "__main__":
    sys.exit(main())
