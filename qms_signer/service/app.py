"""The web app (design plan, Steps 2 to 5, and *Routes*).

Identifying people through Forgejo, the webhook, the signing page, the
document view and the health check; then signing: the intent, the
re-authentication, applying the signatures, and the receipt, with three
login methods: institution login by OIDC or SAML, and the Forgejo password.
"""

import hashlib
import hmac
import json
import logging
import os
import posixpath
import secrets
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
from ..core.policy import auth_subject_matches, parse_registry
from . import (apply as apply_mod, audit, ceremony, config as config_mod, db,
               evidence, intents, notify, render_html, keyconfirm)
from .auth import base as auth_base, forgejo_pw, oidc
from .forgejo import ForgejoError
from .reconcile import STATUS_CONTEXT, PullState, evaluate_pull
from .sessions import DatabaseSessions
from .worker import Service, fork_problem, is_fork

log = logging.getLogger(__name__)

SCOPE = "openid profile read:repository"
IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg",
               ".jpeg": "image/jpeg", ".gif": "image/gif",
               ".webp": "image/webp", ".svg": "image/svg+xml"}
PAGE_CSP = ("default-src 'none'; img-src 'self'; style-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
FILE_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"

# Login methods for signing, in the order offered.
IMPLEMENTED = ("oidc", "saml", "forgejo")
METHOD_NAMES = {"forgejo": "Forgejo password", "oidc": "Login (OIDC)",
                "saml": "Login (SAML)"}


def available_methods(cfg, policy, person=None):
    """Methods switched on here, allowed by the policy, implemented, and,
    for the institution login, named in the policy's `login_systems` and
    set up for this person in the registry."""
    methods = []
    for m in IMPLEMENTED:
        if m not in cfg.auth.enabled or m not in policy.methods_allowed:
            continue
        if m != "forgejo" and auth_base.policy_login_system(
                cfg.auth, policy, m) is None:
            continue
        if m == "oidc" and person is not None and not any(
                dict(i).get("method") == "oidc"
                and dict(i).get("iss") == cfg.auth.oidc.issuer
                for i in person.identities):
            continue
        if m == "saml" and person is not None and not any(
                dict(i).get("method") == "saml"
                and dict(i).get("issuer") == cfg.auth.saml.idp_entity_id
                for i in person.identities):
            continue
        methods.append(m)
    return methods


def create_app(cfg=None, service=None):
    if cfg is None:
        cfg = config_mod.load(os.environ.get(
            "QMS_SIGNER_CONFIG", "/etc/qms-signer/config.toml"))
    service = service or Service(cfg)
    if "saml" in cfg.auth.enabled:
        _saml()  # fails now, not at the first login, without the extra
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
    _signing_routes(app)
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
    @app.get("/favicon.ico")
    def favicon():
        return "", 204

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
        audit.append(_conn(), "identify", forge_user_id=user_id,
                     username=claims.get("preferred_username"))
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
            mirror.sync_tags()
        head = mirror.pull_head(number)
        if is_fork(pr, rc.full_name):
            state = PullState(rc.full_name, number, head=head,
                              problems=[fork_problem(pr, rc.full_name)])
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
        methods = (available_methods(svc.cfg, state.config.policy, person)
                   if state.config else [])
        return render_template(
            "pull.html", pr=pr, rc=rc, state=state, views=views,
            person=person, rendered=rendered, roles=roles,
            forgejo_pr=forgejo_pr, context=STATUS_CONTEXT, methods=methods,
            method_names=METHOD_NAMES,
            locked=auth_base.locked_until(_conn(), uid),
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


# --- signing (Steps 3 to 5) -------------------------------------------------

def _message(title, message, link=None, status=200):
    return render_template("message.html", title=title, message=message,
                           link=link,
                           link_text="Back to the signing page"), status


def _own_intent(intent_id):
    """The intent, if it belongs to the person logged in; otherwise 404."""
    intent = intents.load(_conn(), intent_id)
    if intent is None or intent.forge_user_id != session["user"]["id"]:
        abort(404)
    return intent


def _registry_of(rec):
    """The signer registry the intent named."""
    mirror = _svc().mirrors[rec["repo"]]
    return parse_registry(mirror.repo.cat_blob(rec["registry"]))


def _named(person, otherwise):
    """A registry entry as "legal name (registry ID)"."""
    return f"{person.legal_name} ({person.id})" if person else otherwise


def _pull_link(rec):
    return url_for("pull_page", owner=rec["repo"].split("/")[0],
                   name=rec["repo"].split("/")[1], number=rec["pull"])


def _items(state, person, chosen, now):
    """The intent's items for the rows ticked (values `<document ID>|<role>`),
    checked as Step 3 offers them.  Raises ceremony.CannotSign."""
    paths = {d.label: d.path for d in state.documents}
    wanted = []
    for value in chosen:
        label, sep, role = value.partition("|")
        if not sep or label not in paths:
            raise ceremony.CannotSign(f"{label} is not part of this pull "
                                      "request")
        wanted.append((paths[label], role))
    items = []
    for ds, role in ceremony.plan(state, person, wanted, now):
        meaning = state.config.policy.roles[role]
        doc = ds.document
        items.append({"path": ds.path, "document": doc.doc_id,
                      "title": doc.title, "revision": doc.revision,
                      "blob": ds.result.blob, "role": role,
                      "meaning": meaning.meaning,
                      "statement": meaning.statement})
    return items


def _oidc_on():
    cfg = _svc().cfg
    return "oidc" in cfg.auth.enabled and cfg.auth.oidc is not None


def _provider():
    svc = _svc()
    if not hasattr(svc, "oidc_provider"):
        svc.oidc_provider = oidc.Provider(svc.cfg.auth.oidc)
    return svc.oidc_provider


def _saml():
    """The SAML module, imported only when SAML is used: it needs pysaml2
    (the `saml` extra)."""
    from .auth import saml
    return saml


def _saml_on():
    cfg = _svc().cfg
    return "saml" in cfg.auth.enabled and cfg.auth.saml is not None


def _saml_provider():
    svc = _svc()
    if not hasattr(svc, "saml_provider"):
        svc.saml_provider = _saml().Provider(
            svc.cfg.auth.saml, f"{svc.cfg.base_url}/auth/saml/acs")
    return svc.saml_provider


def _usable_intent(intent_id, method):
    """The person's own intent, still new, offering this method; otherwise
    the response to send instead."""
    intent = _own_intent(intent_id)
    if method not in intent.record["methods"]:
        abort(404)
    if intent.state != "new" or intent.expired:
        return redirect(url_for("intent_page", intent_id=intent_id))
    if auth_base.locked_until(_conn(), session["user"]["id"]):
        return _message("Signing locked", "Too many failed logins: signing "
                        "is locked for you for now.  This incident has been "
                        "reported.", _pull_link(intent.record), 403)
    return intent


def _auth_failed(intent, method, e):
    """Records a failed re-authentication; returns the lockout page if it
    locked the person out, else None."""
    svc = _svc()
    conn = _conn()
    user = session["user"]
    audit.append(conn, "reauth.fail", method=method,
                 forge_user_id=user["id"], intent=intent.id,
                 reason=e.reason)
    notify_cfg = svc.cfg.notify
    rec = intent.record
    signer = _named(_registry_of(rec).people.get(rec["person"]),
                    user["username"])
    registry_link = (f"Signer registry: {svc.cfg.forgejo_url}/{rec['repo']}"
                     f"/src/commit/{rec['branch_commit']}/.qms/signers.yaml")
    # Details one per line, so mail programs link each address whole.
    details = "\n".join(f"{label}: {value}" for label, value in e.details)
    if e.alert:
        svc.notifier.send(
            notify_cfg.qa + notify_cfg.security,
            f"qms-signer: wrong person at a signing login for {signer}",
            f"While {signer} was signing, the login was made by someone "
            f"else.  Nothing was signed.\n\n{details}\n{registry_link}")
    if e.counts and auth_base.record_failure(conn, svc.cfg.auth, user["id"],
                                             user["username"], e.reason):
        audit.append(conn, "lockout", forge_user_id=user["id"],
                     username=user["username"])
        last = ("a login by someone else\n" + details if e.alert
                else e.reason)
        svc.notifier.send(
            notify_cfg.qa + notify_cfg.security,
            f"qms-signer: signing locked for {signer}",
            f"Signing is locked for {signer} for "
            f"{svc.cfg.auth.lockout_s // 60} minutes, after "
            f"{svc.cfg.auth.max_failures} failed logins within "
            f"{svc.cfg.auth.failure_window_s // 60} minutes.  If this was "
            "not them, someone may be trying to sign in their name.\n\n"
            f"Last failure: {last}\n{registry_link}")
        return _message("Signing locked", "Too many failed logins: signing "
                        f"is locked for you for "
                        f"{svc.cfg.auth.lockout_s // 60} minutes.  This "
                        "incident has been reported.",
                        _pull_link(intent.record), 403)
    return None


def _auth_succeeded(intent, result):
    conn = _conn()
    audit.append(conn, "reauth.ok", method=result.method,
                 forge_user_id=session["user"]["id"], intent=intent.id,
                 subject=result.subject, evidence=result.evidence)
    if not intents.authenticated(conn, intent.id, result.to_json()):
        return redirect(url_for("intent_page", intent_id=intent.id))
    return redirect(url_for("intent_apply", intent_id=intent.id))


def _check_person(intent, method, subject, login_system, account):
    """The person who logged in must be the person signing, by the registry
    the intent named (the one the signature will name)."""
    rec = intent.record
    registry = _registry_of(rec)
    signer = registry.people.get(rec["person"])
    if signer is None or not auth_subject_matches(signer, method, subject):
        other = next((p.id for p in registry.people.values()
                      if auth_subject_matches(p, method, subject)), None)
        raise auth_base.AuthFailure(
            "The institution login was made by someone else.  Nothing was "
            "signed, and this incident has been reported.",
            f"logged in as {other or 'an unknown account'} ({subject})",
            alert=True, details=[
                ("Logged in as", _named(registry.people.get(other),
                                        "an account not in the signer "
                                        "registry")),
                ("Login system", login_system),
                ("Account ID there", account)])


def _check_time(intent, when):
    """The login lies between the intent's creation and now."""
    skew = _svc().cfg.auth.auth_skew_s
    if not (intent.created - skew <= when <= time.time() + skew):
        raise auth_base.AuthFailure(
            "The institution login did not ask you to log in again, so the "
            "login cannot be used for signing.  Ask IT to check the login "
            "system.", "the login time is older than the intent",
            counts=False)


def _oidc_result(intent, flow):
    """Steps 4's checks on the provider's reply; returns an AuthResult."""
    svc = _svc()
    cfg = svc.cfg.auth.oidc
    provider = _provider()
    raw = provider.exchange(request.args.get("code", ""),
                            f"{svc.cfg.base_url}/auth/oidc/callback",
                            flow["code_verifier"])
    jwks = provider.keys()
    claims = oidc.verify_id_token(raw, jwks, cfg, flow["nonce"])
    when = oidc.auth_time(claims)
    oidc.check_strength(claims, cfg)
    subject = oidc.subject(claims, cfg)
    # The person who logged in must be the person signing, by the registry
    # the intent named (the one the signature will name).
    _check_person(intent, "oidc", subject, cfg.issuer, claims["sub"])
    _check_time(intent, when)
    hexdigest = evidence.save(
        svc.cfg.state_dir, "oidc", raw, jwks=jwks, issuer=cfg.issuer,
        intent=intent.id, discovery=cfg.discovery_url)
    return auth_base.AuthResult("oidc", subject, when,
                                f"sha256:{hexdigest}")


def _saml_result(intent, flow):
    """Step 4's checks on the provider's Response; returns an AuthResult."""
    svc = _svc()
    saml = _saml()
    cfg = svc.cfg.auth.saml
    provider = _saml_provider()
    resp = provider.parse(flow["response"], flow["id"])
    saml.first_use(_conn(), resp)
    saml.check_strength(resp, cfg)
    when = saml.authn_instant(resp)
    subject = saml.subject(resp, cfg)
    _check_person(intent, "saml", subject, resp.issuer(),
                  saml.account(resp, cfg))
    _check_time(intent, when)
    hexdigest = evidence.save(
        svc.cfg.state_dir, "saml", saml.raw_xml(flow["response"]),
        idp_metadata=provider.metadata(), issuer=resp.issuer(),
        intent=intent.id, request_id=flow["id"],
        metadata_url=cfg.idp_metadata_url, sp_entity_id=cfg.sp_entity_id,
        acs_url=provider.acs_url)
    return auth_base.AuthResult("saml", subject, when,
                                f"sha256:{hexdigest}")


def _saml_enroll_result(flow):
    """The /enroll page with the person's SAML identity."""
    saml = _saml()
    cfg = _svc().cfg.auth.saml
    try:
        resp = _saml_provider().parse(flow["response"], flow["id"])
        saml.first_use(_conn(), resp)
        value = saml.account(resp, cfg)
    except auth_base.AuthFailure as e:
        return _message("Login not accepted", e.message, url_for("enroll"),
                        401)
    def first(*names):
        for name in names:
            if resp.ava.get(name):
                return resp.ava[name][0]
        return None
    identity = {"method": "saml", "issuer": resp.issuer(),
                "nameid": resp.name_id.text if resp.name_id else None,
                "name": first("displayName", "cn"),
                "email": first("email", "mail")}
    if cfg.subject_attribute:
        identity.update(attribute=cfg.subject_attribute, value=value)
    return render_template("enroll.html", oidc_on=_oidc_on(), saml_on=True,
                           identity=identity,
                           today=datetime.now(timezone.utc).strftime(
                               "%Y-%m-%d"))


def _enroll_result(flow):
    """The /enroll page with the person's institution login identity."""
    svc = _svc()
    cfg = svc.cfg.auth.oidc
    if request.args.get("error"):
        return _message("Login not completed", "The institution login was "
                        "cancelled.", url_for("enroll"), 401)
    try:
        provider = _provider()
        raw = provider.exchange(request.args.get("code", ""),
                                f"{svc.cfg.base_url}/auth/oidc/callback",
                                flow["code_verifier"])
        claims = oidc.verify_id_token(raw, provider.keys(), cfg,
                                      flow["nonce"])
    except auth_base.AuthFailure as e:
        return _message("Login not accepted", e.message, url_for("enroll"),
                        401)
    identity = {"method": "oidc", "iss": cfg.issuer, "sub": claims["sub"],
                "name": claims.get("name"), "email": claims.get("email"),
                "username": claims.get("preferred_username")}
    return render_template("enroll.html", oidc_on=True, saml_on=_saml_on(),
                           identity=identity,
                           today=datetime.now(timezone.utc).strftime(
                               "%Y-%m-%d"))


def _signing_routes(app):
    @app.post("/r/<owner>/<name>/pulls/<int:number>/intent")
    @login_required
    def create_intent(owner, name, number):
        svc = _svc()
        rc = _repo_or_404(owner, name)
        back = url_for("pull_page", owner=owner, name=name, number=number)
        chosen = request.form.getlist("row")
        if not chosen:
            return _message("Nothing ticked", "Tick the rows you want to "
                            "sign, then click Sign.", back, 400)
        uid = session["user"]["id"]
        if auth_base.locked_until(_conn(), uid):
            return _message("Signing locked", "Too many failed logins: "
                            "signing is locked for you for now.  This "
                            "incident has been reported.", back, 403)
        pr = svc.forgejo.pull(rc.full_name, number)
        if pr.get("state") != "open" or is_fork(pr, rc.full_name):
            return _message("Cannot sign", "This pull request cannot be "
                            "signed.", back, 409)
        mirror = svc.mirrors[rc.full_name]
        with mirror.lock(timeout=30):
            mirror.fetch_branch()
            mirror.fetch_pull(number)
            mirror.sync_tags()
        head = mirror.pull_head(number)
        if head != request.form.get("head"):
            return _message("The pull request changed", "It changed after "
                            "the page was loaded.  Look at it again before "
                            "signing.", back, 409)
        state = evaluate_pull(mirror, number, head)
        person = ceremony.person_for(state.config, uid)
        if state.problems or person is None:
            return _message("Cannot sign", "You cannot sign this pull "
                            "request.", back, 403)
        methods = available_methods(svc.cfg, state.config.policy, person)
        if not methods:
            return _message("No login method", "No login method for signing "
                            "is available here yet.", back, 409)
        now = datetime.now(timezone.utc)
        try:
            items = _items(state, person, chosen, now)
        except ceremony.CannotSign as e:
            return _message("Cannot sign", f"{e}.", back, 409)
        limit = svc.cfg.auth.max_items_per_reauth
        if limit and len(items) > limit:
            return _message("Too many rows", f"One login may sign at most "
                            f"{limit} rows; tick fewer.", back, 409)
        intent_id = intents.create(
            _conn(), svc.cfg.auth.intent_ttl_s, person=person, pull=state,
            branch_commit=mirror.repo.rev_parse_commit(mirror.branch_ref),
            items=items, methods=methods)
        return redirect(url_for("intent_page", intent_id=intent_id), 303)

    @app.get("/intent/<intent_id>")
    @login_required
    def intent_page(intent_id):
        intent = _own_intent(intent_id)
        if intent.state == "applied":
            return redirect(url_for("receipt", intent_id=intent_id))
        if intent.state != "new" or intent.expired:
            return _message("Start again", "This signing has expired or was "
                            "already used.  Go back to the pull request and "
                            "click Sign again.", _pull_link(intent.record))
        # Always a page of its own, never a redirect onwards: browsers
        # block a form whose redirects leave the site (the page's policy is
        # form-action 'self'), and the signer sees once more what they are
        # about to sign before logging in.
        return render_template("intent.html", intent=intent,
                               methods=intent.record["methods"],
                               method_names=METHOD_NAMES)

    @app.route("/intent/<intent_id>/forgejo", methods=["GET", "POST"])
    @login_required
    def intent_forgejo(intent_id):
        svc = _svc()
        conn = _conn()
        intent = _usable_intent(intent_id, "forgejo")
        if not hasattr(intent, "record"):
            return intent
        error = None
        if request.method == "POST":
            try:
                result = forgejo_pw.check(conn, svc.forgejo, session["user"],
                                          request.form,
                                          svc.cfg.auth.forgejo_source_ids)
            except auth_base.AuthFailure as e:
                locked = _auth_failed(intent, "forgejo", e)
                if locked:
                    return locked
                error = e.message
            else:
                return _auth_succeeded(intent, result)
        page = render_template("forgejo.html", intent=intent, error=error)
        return page, 401 if error else 200

    @app.get("/intent/<intent_id>/oidc")
    @login_required
    def intent_oidc(intent_id):
        svc = _svc()
        intent = _usable_intent(intent_id, "oidc")
        if not hasattr(intent, "record"):
            return intent
        # The intent's ID is the nonce: the provider's signed reply then
        # names this signing and no other (design plan, Step 4).
        return redirect(oidc.start(
            _conn(), _provider(), f"{svc.cfg.base_url}/auth/oidc/callback",
            purpose="sign", forge_user_id=session["user"]["id"],
            nonce=intent.id, intent_id=intent.id))

    @app.get("/auth/oidc/callback")
    @login_required
    def oidc_callback():
        svc = _svc()
        conn = _conn()
        flow = oidc.take_flow(conn, request.args.get("state"))
        if flow is None or flow["forge_user_id"] != session["user"]["id"]:
            return _message("Login expired", "This login is not the one in "
                            "progress, or it took too long.  Start again.",
                            status=400)
        if flow["purpose"] == "enroll":
            return _enroll_result(flow)
        intent = _usable_intent(flow["intent_id"], "oidc")
        if not hasattr(intent, "record"):
            return intent
        if request.args.get("error"):
            audit.append(conn, "reauth.fail", method="oidc",
                         forge_user_id=session["user"]["id"],
                         intent=intent.id,
                         reason=f"provider: {request.args.get('error')}")
            return _message("Login not completed", "The institution login "
                            "was cancelled or refused, so nothing was "
                            "signed.", _pull_link(intent.record), 401)
        try:
            result = _oidc_result(intent, flow)
        except auth_base.AuthFailure as e:
            return _auth_failed(intent, "oidc", e) or _message(
                "Login not accepted", e.message, _pull_link(intent.record),
                401)
        return _auth_succeeded(intent, result)

    @app.get("/intent/<intent_id>/saml")
    @login_required
    def intent_saml(intent_id):
        intent = _usable_intent(intent_id, "saml")
        if not hasattr(intent, "record"):
            return intent
        try:
            url = _saml().start(_conn(), _saml_provider(), purpose="sign",
                                forge_user_id=session["user"]["id"],
                                intent_id=intent.id)
        except auth_base.AuthFailure as e:
            log.error("SAML: %s", e.reason)
            return _message("Login unavailable", e.message,
                            _pull_link(intent.record), 503)
        return redirect(url)

    # Public: what central IT imports to register this service.
    @app.get("/auth/saml/metadata")
    def saml_metadata():
        if not _saml_on():
            abort(404)
        svc = _svc()
        xml = _saml().sp_metadata(svc.cfg.auth.saml,
                                  f"{svc.cfg.base_url}/auth/saml/acs")
        return xml, 200, {"Content-Type": "application/samlmetadata+xml"}

    # The provider's page posts the Response here, cross-site, so without
    # the session cookie: it is only held, and the browser sent on to a
    # page that has the session.
    @app.post("/auth/saml/acs")
    @app.extensions["csrf"].exempt
    def saml_acs():
        saml = _saml()
        response = request.form.get("SAMLResponse", "")
        request_id = saml.in_response_to(response)
        if not saml.hold(_conn(), request_id, response):
            return _message("Login expired", "This login is not one in "
                            "progress, or it took too long.  Start again "
                            "from the signing page.", status=400)
        return redirect(url_for("saml_finish", request_id=request_id), 303)

    @app.get("/auth/saml/finish/<request_id>")
    @login_required
    def saml_finish(request_id):
        flow = _saml().take(_conn(), request_id)
        if flow is None or flow["forge_user_id"] != session["user"]["id"]:
            return _message("Login expired", "This login is not the one in "
                            "progress, or it took too long.  Start again.",
                            status=400)
        if flow["purpose"] == "enroll":
            return _saml_enroll_result(flow)
        intent = _usable_intent(flow["intent_id"], "saml")
        if not hasattr(intent, "record"):
            return intent
        try:
            result = _saml_result(intent, flow)
        except auth_base.AuthFailure as e:
            return _auth_failed(intent, "saml", e) or _message(
                "Login not accepted", e.message, _pull_link(intent.record),
                401)
        return _auth_succeeded(intent, result)

    # --- enrolment: identity values for the registry ------------------------

    @app.get("/enroll")
    @login_required
    def enroll():
        return render_template("enroll.html", oidc_on=_oidc_on(),
                               saml_on=_saml_on(), identity=None)

    @app.get("/enroll/saml")
    @login_required
    def enroll_saml():
        if not _saml_on():
            abort(404)
        try:
            url = _saml().start(_conn(), _saml_provider(), purpose="enroll",
                                forge_user_id=session["user"]["id"])
        except auth_base.AuthFailure as e:
            log.error("SAML: %s", e.reason)
            return _message("Login unavailable", e.message,
                            url_for("enroll"), 503)
        return redirect(url)

    @app.get("/enroll/oidc")
    @login_required
    def enroll_oidc():
        if not _oidc_on():
            abort(404)
        return redirect(oidc.start(
            _conn(), _provider(),
            f"{_svc().cfg.base_url}/auth/oidc/callback", purpose="enroll",
            forge_user_id=session["user"]["id"],
            nonce=secrets.token_urlsafe(24)))

    @app.get("/intent/<intent_id>/apply")
    @login_required
    def intent_apply(intent_id):
        svc = _svc()
        conn = _conn()
        intent = _own_intent(intent_id)
        if intent.state == "applied":
            return redirect(url_for("receipt", intent_id=intent_id))
        if not intents.claim(conn, intent_id):
            return redirect(url_for("intent_page", intent_id=intent_id))
        rec = intent.record
        back = _pull_link(rec)
        try:
            done = apply_mod.apply(svc, conn, intent)
        except apply_mod.PushUnconfirmed as e:
            intents.finish(conn, intent_id, False, {"error": str(e)})
            log.error("intent %s: outcome not known: %s", intent_id[:12], e)
            try:
                svc.notifier.send(
                    svc.cfg.notify.qa, "qms-signer: a signing's outcome is "
                    "not known",
                    f"{session['user']['username']} signed on "
                    f"{svc.cfg.forgejo_url}/{rec['repo']}/pulls/"
                    f"{rec['pull']} (intent {intent_id}), but the push to "
                    "Forgejo failed and Forgejo could not be asked whether "
                    "these tags arrived:\n\n"
                    + "\n".join(f"- {t}" for t in e.tags)
                    + "\n\nIf they are in Forgejo, the signatures stand but "
                    "no receipt was sent.  If not, nothing was signed.")
            except OSError as mail_error:
                log.error("alert for intent %s not sent: %s", intent_id[:12],
                          mail_error)
            return _message("Not known yet", f"{e}.", back, 503)
        except (apply_mod.ApplyError, ForgejoError, ToolError) as e:
            intents.finish(conn, intent_id, False, {"error": str(e)})
            log.warning("intent %s: nothing signed: %s", intent_id[:12], e)
            return _message("Nothing was signed", f"{e}.", back, 409)
        rows = [s.to_json() for s in done.signed]
        pull_url = f"{svc.cfg.forgejo_url}/{rec['repo']}/pulls/{rec['pull']}"
        intents.finish(conn, intent_id, True, {
            "rows": rows, "pull_url": pull_url, "waiting": done.waiting})
        db.enqueue(conn, rec["repo"], "pull", rec["pull"])
        if done.reply_sha256:
            # If the login system's key has no confirmation yet, ask the
            # confirmer; if this fails, the worker's next look does it.
            try:
                keyconfirm.note(svc, conn, rec["repo"], done.reply_sha256)
            except (QmsError, OSError, ValueError, KeyError) as e:
                log.error("intent %s: the confirmer was not asked: %s",
                          intent_id[:12], e)
        try:
            notify.receipt(svc.notifier, [done.person.email],
                           svc.cfg.notify.qa,
                           person_name=done.person.legal_name,
                           pull_url=pull_url, intent_id=intent_id,
                           rows=done.signed)
        except OSError as e:
            log.error("receipt for intent %s not sent: %s", intent_id[:12], e)
        if done.unverified:
            svc.notifier.send(
                svc.cfg.notify.qa, "qms-signer: a new signature does not "
                "verify", "\n".join(f"- {row.tag}: {'; '.join(errors)}"
                                     for row, errors in done.unverified))
        return redirect(url_for("receipt", intent_id=intent_id))

    @app.get("/intent/<intent_id>/receipt")
    @login_required
    def receipt(intent_id):
        intent = _own_intent(intent_id)
        if intent.state != "applied":
            return redirect(url_for("intent_page", intent_id=intent_id))
        return render_template("receipt.html", intent=intent,
                               rows=intent.result["rows"],
                               pull_url=intent.result["pull_url"],
                               waiting=intent.result.get("waiting"),
                               back=_pull_link(intent.record))

