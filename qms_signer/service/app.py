"""The web app (design plan, Steps 2 and 3, and *Routes*).

Milestone M3: identifying people through Forgejo, the webhook, the
read-only signing page, the document view, and the health check.  Nothing
here writes to Forgejo or git except fetching into the mirror.
"""

import hashlib
import hmac
import json
import logging
import os
import posixpath
import time
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import quote

from authlib.integrations.flask_client import OAuth, OAuthError
from flask import (Flask, abort, current_app, g, redirect, render_template,
                   request, session, url_for)
from flask_wtf.csrf import CSRFProtect
from joserfc.errors import JoseError
import requests

from ..core import textcheck
from ..core.docparse import CONFIG_KIND
from ..core.errors import QmsError, ToolError
from . import ceremony, config as config_mod, db, render_html
from .forgejo import ForgejoError
from .reconcile import STATUS_CONTEXT, PullState, evaluate_pull
from .sessions import DatabaseSessions
from .worker import Service, is_fork

log = logging.getLogger(__name__)

SCOPE = "openid profile read:repository"
IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg",
               ".jpeg": "image/jpeg", ".gif": "image/gif",
               ".webp": "image/webp", ".svg": "image/svg+xml"}
PAGE_CSP = ("default-src 'none'; img-src 'self'; style-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
FILE_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"

def create_app(cfg=None, service=None):
    if cfg is None:
        cfg = config_mod.load(os.environ.get(
            "QMS_SIGNER_CONFIG", "/etc/qms-signer/config.toml"))
    service = service or Service(cfg)
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=cfg.secret_key,
        SESSION_COOKIE_NAME=cfg.cookie_name,
        SESSION_COOKIE_SECURE=cfg.secure_cookies,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_HTTPONLY=True,
        WTF_CSRF_TIME_LIMIT=None,
        MAX_CONTENT_LENGTH=25 * 1024 * 1024,
    )
    app.extensions["qms"] = service
    app.session_interface = DatabaseSessions(service.connect,
                                             cfg.session_minutes)
    csrf = CSRFProtect(app)
    oauth = OAuth(app)
    oauth.register(
        "forgejo",
        client_id=cfg.oauth2_client_id,
        client_secret=cfg.oauth2_client_secret,
        # The browser goes to the public address; the service fetches
        # tokens and keys at the internal one.
        authorize_url=f"{cfg.forgejo_url}/login/oauth/authorize",
        access_token_url=f"{cfg.forgejo_internal}/login/oauth/access_token",
        jwks_uri=f"{cfg.forgejo_internal}/login/oauth/keys",
        # Forgejo's issuer is its public address without a trailing slash.
        issuer=cfg.forgejo_url,
        id_token_signing_alg_values_supported=["RS256"],
        client_kwargs={"scope": SCOPE, "code_challenge_method": "S256"},
        overwrite=True,
    )
    app.teardown_appcontext(_close_db)
    app.after_request(_headers)
    app.context_processor(lambda: {"user": session.get("user"),
                                   "cfg": cfg})
    app.jinja_env.filters["utc"] = _utc
    _routes(app, csrf, oauth)
    return app


def _close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def _headers(response):
    if "Content-Security-Policy" not in response.headers:
        response.headers["Content-Security-Policy"] = PAGE_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def _utc(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _svc():
    return current_app.extensions["qms"]


def _conn():
    if "db" not in g:
        g.db = _svc().connect()
    return g.db


def _safe_next(target):
    return (isinstance(target, str) and target.startswith("/")
            and not target.startswith("//") and "\\" not in target)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kw):
        if "user" not in session:
            return redirect(url_for("login", next=request.full_path))
        return view(*args, **kw)
    return wrapper


def _repo_or_404(owner, name):
    rc = _svc().cfg.repo(owner, name)
    if rc is None or rc.full_name not in session.get("readable", []):
        abort(404)
    return rc


def _routes(app, csrf, oauth):
    @app.get("/")
    def index():
        cfg = _svc().cfg
        readable = [r for r in cfg.repos if r in session.get("readable", [])]
        return render_template("index.html", repos=readable)

    # --- identify (Step 2) --------------------------------------------------

    @app.get("/login")
    def login():
        target = request.args.get("next", "/")
        session["next"] = target if _safe_next(target) else "/"
        return oauth.forgejo.authorize_redirect(
            f"{_svc().cfg.base_url}/auth/forgejo/callback")

    @app.get("/auth/forgejo/callback")
    def forgejo_callback():
        svc = _svc()
        try:
            token = oauth.forgejo.authorize_access_token(claims_options={
                "iss": {"essential": True, "values": [svc.cfg.forgejo_url]},
                "sub": {"essential": True}})
        except (OAuthError, JoseError, QmsError, ValueError,
                requests.RequestException) as e:
            log.warning("login failed: %s", e)
            return render_template("message.html", title="Login failed",
                                   message="Forgejo did not confirm who you "
                                   "are.  Please try again."), 400
        claims = token.get("userinfo") or {}
        try:
            user_id = int(claims["sub"])
        except (KeyError, ValueError):
            abort(400)
        access = token["access_token"]
        readable = [full for full in svc.cfg.repos
                    if svc.forgejo.can_read(access, full)]
        # The token is used once, for the check above, and then dropped,
        # so the service can never act in Forgejo as this person.
        del token, access
        target = session.get("next", "/")
        session.clear()
        session.regenerate()
        session["user"] = {"id": user_id,
                           "username": claims.get("preferred_username"),
                           "name": claims.get("name")}
        session["readable"] = readable
        session["login_at"] = time.time()
        log.info("identified Forgejo user %s (%s)", user_id,
                 claims.get("preferred_username"))
        return redirect(target)

    @app.post("/logout")
    def logout():
        session.destroy()
        return render_template("message.html", title="Logged out",
                               message="You are logged out of qms-signer.  "
                               "You are still logged in to Forgejo.")

    # --- the webhook (Step 1) -----------------------------------------------

    @app.post("/hooks/forgejo")
    @csrf.exempt
    def hook():
        cfg = _svc().cfg
        body = request.get_data()
        given = request.headers.get("X-Forgejo-Signature", "")
        expected = hmac.new(cfg.webhook_secret.encode(), body,
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(given, expected):
            log.warning("webhook with a bad signature from %s",
                        request.remote_addr)
            abort(403)
        try:
            payload = json.loads(body)
        except ValueError:
            abort(400)
        full = (payload.get("repository") or {}).get("full_name")
        rc = cfg.repos.get(full)
        event = request.headers.get("X-Forgejo-Event", "")
        if rc is None:
            return "", 202
        if event.startswith("pull_request") and payload.get("number"):
            db.enqueue(_conn(), full, "pull", int(payload["number"]))
        elif (event == "push"
              and payload.get("ref") == f"refs/heads/{rc.branch}"):
            db.enqueue(_conn(), full, "branch")
        return "", 202

    # --- the signing page (Step 3) ------------------------------------------

    @app.get("/status/<owner>/<name>/pulls/<int:number>")
    @login_required
    def status(owner, name, number):
        _repo_or_404(owner, name)
        return redirect(url_for("pull_page", owner=owner, name=name,
                                number=number))

    @app.get("/r/<owner>/<name>/pulls/<int:number>")
    @login_required
    def pull_page(owner, name, number):
        svc = _svc()
        rc = _repo_or_404(owner, name)
        try:
            pr = svc.forgejo.pull(rc.full_name, number)
        except ForgejoError:
            abort(404)
        forgejo_pr = f"{svc.cfg.forgejo_url}/{rc.full_name}/pulls/{number}"
        if pr.get("state") != "open" or (pr.get("base") or {}).get(
                "ref") != rc.branch:
            return render_template(
                "message.html", title=f"Pull request #{number}",
                message=f"This pull request is not open, or not into "
                f"{rc.branch}, so there is nothing to sign.",
                link=forgejo_pr), 200
        mirror = svc.mirrors[rc.full_name]
        with mirror.lock(timeout=30):
            mirror.fetch_branch()
            mirror.fetch_pull(number)
        head = mirror.pull_head(number)
        if is_fork(pr, rc.full_name):
            state = PullState(rc.full_name, number, head=head, problems=[
                "pull requests from forks cannot be signed"])
        else:
            state = evaluate_pull(mirror, number, head)
        uid = session["user"]["id"]
        person = ceremony.person_for(state.config, uid)
        now = datetime.now(timezone.utc)
        views = ceremony.pull_view(state, person, now)
        tree = {e.path: e for e in mirror.repo.ls_tree(head)
                if e.type == "blob"}

        def asset_url(path):
            entry = tree.get(path)
            ext = posixpath.splitext(path)[1].lower()
            if entry is None or ext not in IMAGE_TYPES:
                return None
            return url_for("blob", owner=owner, name=name, sha=entry.oid,
                           path=path)

        # Each document is shown in its canonical form: the bytes that are
        # signed, with the Name and Signature/Date cells blank.
        rendered = {}
        for v in views:
            ds = v.state
            if ds.document is None:
                continue
            data = ds.document.canonical
            if ds.kind != CONFIG_KIND:
                rendered[ds.path] = render_html.render(ds.path, data,
                                                       asset_url)
            else:
                text = data.decode("utf-8", errors="replace")
                rendered[ds.path] = render_html.Rendered(
                    None, render_html.source_html(text), None,
                    textcheck.scan(text))
        roles = state.config.policy.roles if state.config else {}
        return render_template(
            "pull.html", pr=pr, rc=rc, state=state, views=views,
            person=person, rendered=rendered, roles=roles,
            forgejo_pr=forgejo_pr, context=STATUS_CONTEXT,
            username_mismatch=(person is not None and person.forge_username
                               != session["user"].get("username")))

    @app.get("/r/<owner>/<name>/blob/<sha>")
    @login_required
    def blob(owner, name, sha):
        svc = _svc()
        rc = _repo_or_404(owner, name)
        path = request.args.get("path", "")
        repo = svc.mirrors[rc.full_name].repo
        if (len(sha) != 40 or not all(c in "0123456789abcdef" for c in sha)
                or repo.object_type(sha) != "blob"):
            abort(404)
        data = repo.cat_blob(sha)
        ext = posixpath.splitext(path)[1].lower()
        if ext in IMAGE_TYPES:
            return data, 200, {
                "Content-Type": IMAGE_TYPES[ext],
                "Content-Security-Policy": FILE_CSP,
                "Cache-Control": "private, max-age=3600"}
        if ext == ".md":
            rendered = render_html.render(path, data, lambda p: None)
            return render_template("blob.html", rc=rc, sha=sha, path=path,
                                   rendered=rendered)
        return data, 200, {
            "Content-Type": "application/octet-stream",
            "Content-Disposition": f"attachment; filename*=UTF-8''"
                                   f"{quote(posixpath.basename(path))}",
            "Content-Security-Policy": FILE_CSP}

    # --- health -------------------------------------------------------------

    @app.get("/healthz")
    def healthz():
        svc = _svc()
        checks = {}
        ok = True
        try:
            _conn().execute("SELECT 1")
            checks["database"] = "ok"
        except Exception as e:  # reported, not raised
            checks["database"] = f"failed: {e}"
            ok = False
        for full, mirror in svc.mirrors.items():
            checks[f"mirror {full}"] = ("ok" if (mirror.path / "HEAD").exists()
                                        else "not fetched yet")
        return {"ok": ok, "checks": checks}, 200 if ok else 503

    @app.errorhandler(ToolError)
    def git_failed(e):
        log.error("git: %s", e)
        return render_template("message.html", title="Repository unavailable",
                               message="qms-signer could not update its copy "
                               "of the repository.  Please try again "
                               "shortly."), 503

    @app.errorhandler(ForgejoError)
    def forgejo_down(e):
        log.error("Forgejo: %s", e)
        return render_template("message.html", title="Forgejo unavailable",
                               message="Forgejo could not be reached.  "
                               "Please try again shortly."), 502
