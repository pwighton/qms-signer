"""A small Forgejo API client for the setup step (standard library only)."""

import base64
import json
import urllib.error
import urllib.request


class ApiError(Exception):
    def __init__(self, method, path, status, body):
        super().__init__(f"{method} {path}: HTTP {status}: {body[:300]}")
        self.status = status


class Forgejo:
    def __init__(self, base, user, password):
        self.base = base.rstrip("/")
        self.user = user
        self._auth = "Basic " + base64.b64encode(
            f"{user}:{password}".encode()).decode()

    def call(self, method, path, body=None, *, sudo=None, auth=None,
             allow=()):
        """Returns the decoded JSON reply, or None for statuses in allow."""
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{self.base}/api/v1{path}", data=data,
                                     method=method)
        req.add_header("Authorization", auth or self._auth)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if sudo:
            req.add_header("Sudo", sudo)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            if e.code in allow:
                return None
            raise ApiError(method, path, e.code,
                           e.read().decode(errors="replace")) from None
        return json.loads(raw) if raw else {}

    def basic(self, user, password):
        return "Basic " + base64.b64encode(
            f"{user}:{password}".encode()).decode()
