"""End to end in a real browser (Chromium, through Playwright), against the
running demo.

The other end-to-end tests drive the pages with an HTTP client, which
applies none of a browser's rules: content security policy, cookies'
SameSite, scripts.  A Sign button that a browser silently blocked once
passed them all.  These tests click through as a person would and fail on
any browser error on qms-signer's pages.

They use a pull request of their own, so pull request #1 stays as the D1,
M3 and D2 checks expect.  They need the `browser` extra and Chromium:

    .venv/bin/pip install -e '.[browser]'
    .venv/bin/playwright install chromium
"""

import base64
import os
import re
import secrets

import pytest

from tests.support.demo import controlled_text
from tests.support.demo_env import FORGEJO, REPO, SIGNER, needs_demo
from tests.support.forgejo_local import Admin

sync_api = pytest.importorskip("playwright.sync_api",
                               reason="needs the browser extra")

pytestmark = needs_demo

SOP_005 = "SOP-005--Study_Design_Review_Procedure.md"


@pytest.fixture(scope="module")
def chromium():
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except sync_api.Error as e:
            pytest.skip(f"Chromium for Playwright is not installed: {e}")
        yield browser
        browser.close()


class Person:
    """One person's browser, with a record of every console error and
    content security policy report on qms-signer's pages."""

    def __init__(self, chromium, name):
        self.name = name
        self.context = chromium.new_context()
        self.page = self.context.new_page()
        self.errors = []
        self.page.on("console", self._console)
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))

    def _console(self, msg):
        url = (msg.location or {}).get("url", "") or self.page.url
        if msg.type == "error" and (url.startswith(SIGNER)
                                    or "Content Security Policy" in msg.text):
            self.errors.append(msg.text)

    def log_in_to_forgejo(self):
        page = self.page
        page.goto(f"{FORGEJO}/user/oauth2/keycloak")
        page.fill("#username", self.name)
        page.fill("#password", f"{self.name}-demo")
        page.click("#kc-login")
        page.wait_for_url(f"{FORGEJO}/**")

    def open_signing_page(self, number):
        url = f"{SIGNER}/r/{REPO}/pulls/{number}"
        self.page.goto(url)
        if self.page.locator("#authorize-app").count():
            self.page.click("#authorize-app")  # Forgejo, the first time
        self.page.wait_for_url(url)

    def close(self):
        self.context.close()


@pytest.fixture
def people(chromium):
    made = []

    def make(name):
        person = Person(chromium, name)
        person.log_in_to_forgejo()
        made.append(person)
        return person
    yield make
    for person in made:
        person.close()


@pytest.fixture(scope="module")
def browser_pull():
    """A pull request adding one new SOP, opened as Alice."""
    admin = Admin(FORGEJO, (os.environ.get("QMS_ADMIN_USER", "qms-admin"),
                            os.environ.get("QMS_ADMIN_PASSWORD",
                                           "qms-admin-demo-1")))
    suffix = secrets.token_hex(3)
    text = controlled_text(SOP_005).replace(
        "- Document ID: SOP-005", "- Document ID: SOP-090", 1).replace(
        "- Title: Study Design Review Procedure",
        "- Title: Browser Check", 1)
    path = f"SOP-090--Browser_Check_{suffix}.md"
    admin.api("POST", f"/repos/{REPO}/contents/{path}", {
        "branch": "main", "new_branch": f"browser-{suffix}",
        "message": "Add SOP-090",
        "content": base64.b64encode(text.encode()).decode()}, sudo="alice")
    pr = admin.api("POST", f"/repos/{REPO}/pulls", {
        "title": "Browser check", "head": f"browser-{suffix}",
        "base": "main"}, sudo="alice")
    return pr["number"]


def test_the_signing_page_in_a_browser(people):
    bob = people("bob")
    bob.open_signing_page(1)
    page = bob.page
    assert page.locator('input[name="row"]').count() == 17
    # QM-001's figure loads from the mirror, under the sandbox policy.
    page.locator("summary", has_text="Read QM-001").click()
    figure = page.locator("#QM-001 .rendered img").first
    sync_api.expect(figure).to_be_visible()
    assert figure.evaluate("img => img.naturalWidth") > 0
    assert bob.errors == []


def test_signing_in_a_browser(people, browser_pull):
    alice = people("alice")
    alice.open_signing_page(browser_pull)
    page = alice.page
    page.locator('input[name="row"][value="SOP-090|Author"]').check()
    page.get_by_role("button", name="Sign the ticked rows").first.click()

    # Our own page, never a redirect off the site straight from the form.
    page.wait_for_url(re.compile(rf"{re.escape(SIGNER)}/intent/[0-9a-f]+$"))
    sync_api.expect(page.locator("h1")).to_have_text(
        "You are about to sign")
    sync_api.expect(page.locator("table.rows")).to_contain_text(
        "Authorship")

    # The forced login: Keycloak asks for the password although Alice is
    # logged in.  A wrong one is Keycloak's to refuse.
    page.get_by_role("link", name="Login (OIDC)", exact=True).click()
    sync_api.expect(page.get_by_text(
        "Please re-authenticate to continue")).to_be_visible()
    page.fill("#password", "wrong-password")
    page.click("#kc-login")
    sync_api.expect(page.get_by_text(
        "Invalid username or password.")).to_be_visible()
    page.fill("#password", "alice-demo")
    page.click("#kc-login")

    page.wait_for_url(re.compile(r".*/intent/[0-9a-f]+/receipt$"))
    sync_api.expect(page.locator("h1")).to_have_text("Signed")
    sync_api.expect(page.locator("table.rows tbody tr")).to_have_count(1)
    sync_api.expect(page.locator("table.rows")).to_contain_text(
        "SOP-090 Browser Check, revision 1")
    assert alice.errors == []


def test_signing_with_saml_in_a_browser(people, browser_pull):
    """Keycloak's page posts the SAML Response back cross-site, without
    the session cookie; the browser must still reach the receipt."""
    bob = people("bob")
    bob.open_signing_page(browser_pull)
    page = bob.page
    page.locator('input[name="row"][value="SOP-090|Approver"]').check()
    page.get_by_role("button", name="Sign the ticked rows").first.click()
    page.wait_for_url(re.compile(rf"{re.escape(SIGNER)}/intent/[0-9a-f]+$"))
    page.get_by_role("link", name="Login (SAML)", exact=True).click()
    sync_api.expect(page.locator("#kc-form-login")).to_be_visible()
    page.fill("#password", "bob-demo")
    page.click("#kc-login")

    page.wait_for_url(re.compile(r".*/intent/[0-9a-f]+/receipt$"))
    sync_api.expect(page.locator("h1")).to_have_text("Signed")
    sync_api.expect(page.locator("table.rows")).to_contain_text(
        "SOP-090 Browser Check, revision 1")
    assert bob.errors == []


def test_logging_out_in_a_browser(people):
    carol = people("carol")
    carol.open_signing_page(1)
    carol.page.get_by_role("button", name="Log out").click()
    sync_api.expect(carol.page.locator("h1")).to_have_text("Logged out")
    assert carol.errors == []
