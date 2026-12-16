"""A small in-process stand-in for Forgejo's API, for the service tests.

It keeps pull requests, commit statuses and comments in memory, and records
every write so tests can see what the service posted.  Git itself is a bare
repository on disk, which the service's mirror fetches from directly.
"""

import base64
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BOT = {"id": 7, "login": "qms-bot"}
TOKEN = "bot-token"


class FakeForgejo:
    def __init__(self, full_name="demo-institute/obs-qms"):
        self.full_name = full_name
        self.description = "QMS documents (test)"
        self.pulls = {}  # number -> pull request JSON
        self.statuses = {}  # sha -> [status JSON, oldest first]
        self.comments = {}  # number -> [comment JSON]
        self.readers = {}  # OAuth access token -> may read the repository
        # Accounts for the password method: username -> id, password, the
        # codes currently valid if two-factor is enrolled, login source,
        # and access tokens (which Forgejo accepts in the password slot).
        self.accounts = {}
        self.writes = []  # (method, path, body)
        self.dispatches = []  # (repository, workflow, body): workflow runs
        self.dispatch_fails = False
        self._next_id = 1000
        self._lock = threading.Lock()

    # --- state helpers for tests --------------------------------------------

    def add_pull(self, number, head_sha, *, branch="topic", base="main",
                 title="A change", fork=False, state="open"):
        head_repo = "someone/obs-qms" if fork else self.full_name
        self.pulls[number] = {
            "number": number, "title": title, "state": state,
            "head": {"ref": branch, "sha": head_sha,
                     "repo": {"full_name": head_repo}},
            "base": {"ref": base, "repo": {"full_name": self.full_name}},
        }
        self.comments.setdefault(number, [])

    def add_account(self, username, user_id, password, *, codes=None,
                    source_id=0, tokens=()):
        self.accounts[username] = {"id": user_id, "password": password,
                                   "codes": codes, "source_id": source_id,
                                   "tokens": set(tokens)}

    def _user_api(self, auth, otp):
        """GET /api/v1/user with a person's credentials, as Forgejo answers
        it (Phase 0, item 3)."""
        if auth.startswith("Bearer "):
            token = auth.split(" ", 1)[1]
            for name, a in self.accounts.items():
                if token in a["tokens"]:
                    return 200, self._user(name)
            return 401, {"message": "invalid token"}
        if not auth.startswith("Basic "):
            return 403, {"message": "token does not have at least one of "
                                    "required scope(s): [read:user]"}
        user, _, password = base64.b64decode(auth[6:]).decode().partition(":")
        a = self.accounts.get(user)
        if a is None:
            return 401, {"message": "user does not exist"}
        if password in a["tokens"]:
            return 200, self._user(user)  # no two-factor check (the hole)
        if password != a["password"]:
            return 401, {"message": "wrong password"}
        if a["codes"] is not None and otp not in a["codes"]:
            return 401, {"message": "OTP required"}
        return 200, self._user(user)

    def _user(self, name):
        a = self.accounts[name]
        return {"id": a["id"], "login": name, "source_id": a["source_id"]}

    def bot_comments(self, number):
        return [c["body"] for c in self.comments.get(number, [])
                if c["user"]["login"] == BOT["login"]]

    def latest(self, sha):
        found = self.statuses.get(sha, [])
        return found[-1] if found else None

    # --- the server ---------------------------------------------------------

    def start(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, code, obj=None):
                data = b"" if obj is None else json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _auth(self):
                return self.headers.get("Authorization", "")

            def do_GET(self):
                with fake._lock:
                    url = urlparse(self.path)
                    if url.path == "/api/v1/user":
                        code, obj = fake._user_api(
                            self._auth(), self.headers.get("X-Forgejo-OTP"))
                    else:
                        code, obj = fake.get(url, self._auth())
                self._reply(code, obj)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length) or b"null")
                with fake._lock:
                    code, obj = fake.post(urlparse(self.path).path, body,
                                          self._auth())
                self._reply(code, obj)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()

    def _id(self):
        self._next_id += 1
        return self._next_id

    def get(self, url, auth):
        path, query = url.path, parse_qs(url.query)
        repo = f"/api/v1/repos/{self.full_name}"
        if path == repo and auth.startswith("Bearer "):
            if self.readers.get(auth.split(" ", 1)[1]):
                return 200, {"full_name": self.full_name,
                             "permissions": {"pull": True, "push": False,
                                             "admin": False}}
            return 404, {"message": "not found"}
        if auth != f"token {TOKEN}":
            return 401, {"message": "token is required"}
        if path == repo:
            return 200, {"full_name": self.full_name,
                         "description": self.description,
                         "permissions": {"pull": True, "push": True,
                                         "admin": False}}
        if path == f"{repo}/pulls":
            page = int(query.get("page", ["1"])[0])
            items = [p for p in self.pulls.values()
                     if p["state"] == query.get("state", ["open"])[0]]
            return 200, items if page == 1 else []
        m = re.fullmatch(f"{repo}/pulls/(\\d+)", path)
        if m:
            pr = self.pulls.get(int(m[1]))
            return (200, pr) if pr else (404, {"message": "not found"})
        m = re.fullmatch(f"{repo}/commits/([0-9a-f]+)/status", path)
        if m:
            latest = {}
            for s in self.statuses.get(m[1], []):
                latest[s["context"]] = s
            return 200, {"statuses": list(latest.values())}
        m = re.fullmatch(f"{repo}/issues/(\\d+)/comments", path)
        if m:
            return 200, self.comments.get(int(m[1]), [])
        return 404, {"message": f"no route {path}"}

    def post(self, path, body, auth):
        if auth != f"token {TOKEN}":
            return 401, {"message": "token is required"}
        repo = f"/api/v1/repos/{self.full_name}"
        m = re.fullmatch("/api/v1/repos/([^/]+/[^/]+)/actions/workflows/"
                         "([^/]+)/dispatches", path)
        if m:
            if self.dispatch_fails:
                return 500, {"message": "no runner"}
            self.dispatches.append((m[1], m[2], body))
            return 204, None
        self.writes.append(("POST", path, body))
        m = re.fullmatch(f"{repo}/statuses/([0-9a-f]+)", path)
        if m:
            status = {"id": self._id(), "status": body["state"],
                      "context": body["context"],
                      "description": body["description"],
                      "target_url": body["target_url"]}
            self.statuses.setdefault(m[1], []).append(status)
            return 201, status
        m = re.fullmatch(f"{repo}/issues/(\\d+)/comments", path)
        if m:
            comment = {"id": self._id(), "body": body["body"], "user": BOT}
            self.comments.setdefault(int(m[1]), []).append(comment)
            return 201, comment
        return 404, {"message": f"no route {path}"}
