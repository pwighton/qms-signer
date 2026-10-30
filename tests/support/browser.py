"""A scripted browser for the end-to-end tests (httpx).

Keycloak marks its login cookies Secure even over HTTP.  Browsers treat
localhost names as secure contexts and send them anyway; Python's cookie jar
does not, so the default policy is patched in test processes (Phase 0,
finding F10).
"""

import http.cookiejar
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup


def allow_secure_cookies_on_localhost():
    policy = http.cookiejar.DefaultCookiePolicy
    if getattr(policy, "_localhost_patched", False):
        return
    original = policy.return_ok_secure

    def return_ok_secure(self, cookie, request):
        host = urlparse(request.get_full_url()).hostname or ""
        if host == "localhost" or host.endswith(".localhost"):
            return True
        return original(self, cookie, request)

    policy.return_ok_secure = return_ok_secure
    policy._localhost_patched = True


def browser():
    allow_secure_cookies_on_localhost()
    return httpx.Client(follow_redirects=True, timeout=30)


def keycloak_login(client, response, username, password):
    """Fills in Keycloak's login form on `response`; returns the reply."""
    form = BeautifulSoup(response.text, "html.parser").find(
        "form", id="kc-form-login")
    assert form is not None, "no Keycloak login form"
    return client.post(urljoin(str(response.url), form["action"]),
                       data={"username": username, "password": password,
                             "credentialId": ""})


def post_saml_response(client, response):
    """Submits the identity provider's page that carries a SAML Response
    back to the service (a browser does this with the page's script);
    returns the final reply."""
    form = BeautifulSoup(response.text, "html.parser").find(
        "form", attrs={"method": lambda m: m and m.lower() == "post"})
    assert form is not None and form.find(
        "input", attrs={"name": "SAMLResponse"}), "no SAML Response form"
    data = {i["name"]: i.get("value", "") for i in form.find_all("input")
            if i.get("name")}
    return client.post(urljoin(str(response.url), form["action"]), data=data)


def forgejo_login_via_keycloak(client, forgejo_url, username, password):
    page = client.get(f"{forgejo_url}/user/oauth2/keycloak")
    return keycloak_login(client, page, username, password)


def forgejo_authorize_if_asked(client, response):
    """Answers Forgejo's "Authorize application" page, shown the first time
    a person logs in to an OAuth2 application; returns the final reply."""
    soup = BeautifulSoup(response.text, "html.parser")
    form = soup.find("form", action=lambda a: a and a.endswith(
        "/login/oauth/grant"))
    if form is None:
        return response
    data = {i["name"]: i.get("value", "") for i in form.find_all("input")
            if i.get("name")}
    data["granted"] = "true"
    return client.post(urljoin(str(response.url), form["action"]), data=data)
