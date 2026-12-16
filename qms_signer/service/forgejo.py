"""The Forgejo API, as the bot (pull requests, statuses, comments) and, during
login, as the person with the token Forgejo gave the service.

Every call goes to Forgejo's internal address.  Forgejo sends webhooks once
and never retries, so nothing here is relied on to have happened: the
worker's sweep repeats the checks (design plan, Step 1).
"""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests

from ..core.errors import QmsError


class ForgejoError(QmsError):
    """Forgejo refused a call or could not be reached."""


class Forgejo:
    def __init__(self, base_url, token=None, timeout=30):
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.http = requests.Session()

    def call(self, method, path, body=None, params=None, token=None,
             bearer=None, allow=()):
        """One API call; returns the decoded JSON, or None for 204 and for
        the status codes in `allow`."""
        headers = {"Accept": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        elif token or self.token:
            headers["Authorization"] = f"token {token or self.token}"
        url = path if path.startswith("http") else f"{self.base}{path}"
        try:
            r = self.http.request(method, url, json=body, params=params,
                                  headers=headers, timeout=self.timeout)
        except requests.RequestException as e:
            raise ForgejoError(f"{method} {path}: {e}") from None
        if r.status_code in allow:
            return None
        if r.status_code >= 400:
            raise ForgejoError(f"{method} {path}: HTTP {r.status_code} "
                               f"{r.text[:200]}")
        if r.status_code == 204 or not r.content:
            return None
        return r.json()

    def api(self, method, path, **kw):
        return self.call(method, f"/api/v1{path}", **kw)

    def clock_offset(self):
        """Forgejo's clock less this machine's, in seconds, from the Date
        header of a reply."""
        try:
            r = self.http.get(f"{self.base}/api/v1/version",
                              timeout=self.timeout)
            theirs = parsedate_to_datetime(r.headers["Date"])
        except (requests.RequestException, KeyError, ValueError) as e:
            raise ForgejoError(f"Forgejo's clock: {e}") from None
        return (theirs - datetime.now(timezone.utc)).total_seconds()

    def pages(self, path, params=None, limit=50):
        items, page = [], 1
        while True:
            batch = self.api("GET", path, params={**(params or {}),
                                                  "page": page,
                                                  "limit": limit})
            items += batch
            if len(batch) < limit:
                return items
            page += 1

    # --- as the bot ---------------------------------------------------------

    def repository(self, full_name):
        return self.api("GET", f"/repos/{full_name}")

    def open_pulls(self, full_name):
        return self.pages(f"/repos/{full_name}/pulls", {"state": "open"})

    def pull(self, full_name, number):
        return self.api("GET", f"/repos/{full_name}/pulls/{number}")

    def latest_status(self, full_name, sha, context):
        """The newest status with this context on the commit, or None."""
        combined = self.api("GET", f"/repos/{full_name}/commits/{sha}/status")
        for s in (combined or {}).get("statuses") or []:
            if s.get("context") == context:
                return s
        return None

    def post_status(self, full_name, sha, state, context, description,
                    target_url):
        return self.api("POST", f"/repos/{full_name}/statuses/{sha}", body={
            "state": state, "context": context,
            "description": description[:255], "target_url": target_url})

    def comments(self, full_name, number):
        """Every comment on the issue or pull request, oldest first (the API
        returns them all at once)."""
        return self.api("GET", f"/repos/{full_name}/issues/{number}/comments")

    def post_comment(self, full_name, number, body):
        return self.api("POST", f"/repos/{full_name}/issues/{number}/comments",
                        body={"body": body})

    def dispatch_workflow(self, full_name, workflow, ref, inputs):
        """Starts a workflow of another repository (the confirmer's), where
        the bot may do that and nothing else."""
        return self.api(
            "POST",
            f"/repos/{full_name}/actions/workflows/{workflow}/dispatches",
            body={"ref": ref, "inputs": inputs})

    # --- with a person's OAuth2 token, during login -------------------------

    def status_code(self, method, path, **kw):
        """Only the HTTP status of a call (for the password checks)."""
        headers = {"Accept": "application/json", **kw.pop("headers", {})}
        try:
            r = self.http.request(method, f"{self.base}{path}",
                                  headers=headers, timeout=self.timeout,
                                  **kw)
        except requests.RequestException as e:
            raise ForgejoError(f"{method} {path}: {e}") from None
        return r.status_code, (r.json() if r.status_code == 200 else None)

    def userinfo(self, access_token):
        return self.call("GET", "/login/oauth/userinfo", bearer=access_token)

    def can_read(self, access_token, full_name):
        """True if the token's owner may read the repository."""
        repo = self.api("GET", f"/repos/{full_name}", bearer=access_token,
                        allow=(401, 403, 404))
        return bool(repo and (repo.get("permissions") or {}).get("pull"))
