"""M3's exit checks, against a running demo with the signing service:
the first-release pull request shows "0 of 51" (17 documents times 3 rows),
and each person's signing page shows what they could sign.

    QMS_DEMO=native .venv/bin/python -m pytest tests/e2e -m demo
"""

import os
import time

import httpx
import pytest

from tests.support.browser import (browser, forgejo_authorize_if_asked,
                                   forgejo_login_via_keycloak)
from tests.support.demo_env import FORGEJO, REPO, SIGNER, needs_demo

pytestmark = needs_demo

CAN_SIGN = "You can sign this row."
PAGE = f"{SIGNER}/r/{REPO}/pulls/1"


def _admin():
    return (os.environ.get("QMS_ADMIN_USER", "qms-admin"),
            os.environ.get("QMS_ADMIN_PASSWORD", "qms-admin-demo-1"))


@pytest.fixture(scope="module")
def head():
    pr = httpx.get(f"{FORGEJO}/api/v1/repos/{REPO}/pulls/1",
                   auth=_admin()).json()
    return pr["head"]["sha"]


def _status(head):
    combined = httpx.get(
        f"{FORGEJO}/api/v1/repos/{REPO}/commits/{head}/status",
        auth=_admin()).json()
    for s in combined.get("statuses") or []:
        if s["context"] == "qms/signatures":
            return s
    return None


def test_the_first_release_shows_0_of_51(head):
    # The worker's sweep runs every 15 s in the demo.
    end = time.time() + 90
    while (status := _status(head)) is None and time.time() < end:
        time.sleep(3)
    assert status is not None, "no qms/signatures status after 90 s"
    assert (status["status"], status["description"]) == (
        "pending", "0 of 51 signatures")
    assert status["target_url"] == f"{SIGNER}/status/{REPO}/pulls/1"
    comments = httpx.get(f"{FORGEJO}/api/v1/repos/{REPO}/issues/1/comments",
                         auth=_admin()).json()
    bot = [c["body"] for c in comments if c["user"]["login"] == "qms-bot"]
    assert len(bot) == 1
    assert "**Signatures: 0 of 51**" in bot[0]
    assert bot[0].count("[Sign](") == 51


def _signing_page(user, password):
    client = browser()
    forgejo_login_via_keycloak(client, FORGEJO, user, password)
    page = forgejo_authorize_if_asked(client, client.get(PAGE))
    assert str(page.url) == PAGE, page.url
    return page.text


def test_bob_can_sign_the_17_approver_rows():
    html = _signing_page("bob", "bob-demo")
    assert "Logged in as Bob Jones (bob)" in " ".join(html.split())
    assert html.count(CAN_SIGN) == 17
    assert "0 of 51 rows are signed." in html


def test_dave_can_sign_the_16_sop_approver_rows():
    html = _signing_page("dave", "dave-demo")
    assert html.count(CAN_SIGN) == 16
    assert "You do not hold the Approver role for qm documents" in html


def test_mallory_has_nothing_to_sign():
    html = _signing_page("mallory", "mallory-demo")
    assert CAN_SIGN not in html
    assert "There is nothing here for you to sign." in html


def test_health():
    r = httpx.get(f"{SIGNER}/healthz")
    assert r.status_code == 200 and r.json()["ok"]
