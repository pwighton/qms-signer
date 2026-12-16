"""The demo's setup step (implementation plan, *Setup step*).

    python -m demo.seed

Settings come from QMS_* environment variables; the defaults are the
compose addresses, and demo/native/setup.sh sets the native ones.  Each
step is skipped if already done, and a marker file in the state directory
stops a second full run.
"""

import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from qms_signer.core.gitio import Repo
from qms_signer.core.trust import pins_at

from .forgejo import Forgejo
from .obsqms import release_files
from .people import (AUDITOR, BOT, CONFIRM_REPO, CONFIRMER, ORG, PEOPLE,
                     REPO, TEAMS)

QMS_FILES = (".qms/policy.yaml", ".qms/signers.yaml", ".qms/allowed_signers",
             ".qms/tsa-roots.pem")

POLICY = {
    "version": 1,
    "kinds": {
        "qm": {"paths": ["QM-*.md"], "id_regex": "QM-[0-9]{3}"},
        "sop": {"paths": ["SOP-*.md"], "id_regex": "SOP-[0-9]{3}"},
        "wi": {"paths": ["WI-*.md"], "id_regex": "WI-[0-9]{3}"},
    },
    "roles": [
        {"name": "Author", "slug": "author", "meaning": "Authorship",
         "statement": "I wrote or revised this document and it is complete "
                      "and accurate to the best of my knowledge."},
        {"name": "Approver", "slug": "approver", "meaning": "Approval",
         "statement": "I approve this document for use."},
        {"name": "QA Representative", "slug": "qa-representative",
         "meaning": "QA Approval",
         "statement": "This document meets the requirements of the QMS."},
    ],
    "min_roles": {kind: {"QA Representative": 1}
                  for kind in ("qm", "sop", "wi", "qms-config")},
    "separation_of_duties": [["Author", "QA Representative"]],
    "one_row_per_person": False,
    "methods_allowed": ["oidc", "saml"],
    "max_tsa_skew_s": 120,
}

README = """# obs-qms (demo)

The QMS documents of a demo institute, signed with qms-signer.

- `.qms/` holds the signing policy, the signer registry, the service's
  public key and the timestamping authority's root certificate.  They
  change only through signed pull requests.
- The documents arrive in the "First release of the QMS" pull request.
"""


class Settings:
    def __init__(self):
        env = os.environ.get
        self.forgejo = env("QMS_FORGEJO_INTERNAL", "http://forgejo:3000")
        self.forgejo_public = env("QMS_FORGEJO_URL",
                                  "http://forgejo.localhost:3000")
        self.keycloak = env("QMS_KEYCLOAK_INTERNAL", "http://keycloak:8080")
        self.keycloak_public = env("QMS_KEYCLOAK_URL",
                                   "http://keycloak.localhost:8080")
        self.signer = env("QMS_SIGNER_INTERNAL", "http://signer-web:8000")
        self.signer_public = env("QMS_SIGNER_URL",
                                 "http://signer.localhost:8000")
        self.tsa = env("QMS_TSA_URL", "http://tsa:3004/api/v1/timestamp")
        self.tsa_root = Path(env("QMS_TSA_ROOT", "/tsa/root.pem"))
        self.smtp_host = env("QMS_SMTP_HOST", "mailpit")
        self.smtp_port = int(env("QMS_SMTP_PORT", "1025"))
        self.admin_user = env("QMS_ADMIN_USER", "qms-admin")
        self.admin_password = os.environ["QMS_ADMIN_PASSWORD"]
        self.oidc_secret = env("QMS_SIGNER_OIDC_SECRET",
                               "qms-signer-oidc-demo-secret")
        self.state = Path(env("QMS_STATE_DIR", "/state"))
        # The confirmer's side: its key and its runner's registration
        # token.  The signing service never reads this folder.
        self.confirm_state = Path(env("QMS_CONFIRM_STATE", "/confirm"))
        self.confirm_bin = env("QMS_CONFIRM_BIN", "qms-confirm")
        # Native mode: xmlsec1 is not on PATH (docs/phase0.md).
        self.xmlsec1 = env("QMS_XMLSEC1")
        self.bundle = Path(env("QMS_OBS_QMS_BUNDLE",
                               "/app/demo/obs-qms.bundle"))
        self.pr_sweep_s = int(env("QMS_PR_SWEEP_S", "15"))
        self.main_check_s = int(env("QMS_MAIN_CHECK_S", "30"))

    @property
    def issuer(self):
        return f"{self.keycloak_public}/realms/demo"


def log(message):
    print(f"setup: {message}", flush=True)


def wait_for(url, what, timeout=600):
    end = time.time() + timeout
    while True:
        try:
            with urllib.request.urlopen(url, timeout=5):
                return
        except urllib.error.HTTPError as e:
            if e.code < 500:
                return
        except OSError:
            pass
        if time.time() > end:
            sys.exit(f"setup: {what} did not answer at {url}")
        time.sleep(2)


def write_secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


# --- Forgejo ----------------------------------------------------------------

def ensure_user(api, username, email, full_name, password=None):
    user = api.call("GET", f"/users/{username}", allow=(404,))
    if user is None:
        user = api.call("POST", "/admin/users", {
            "username": username, "email": email, "full_name": full_name,
            "password": password or secrets.token_urlsafe(24),
            "must_change_password": False})
        log(f"created Forgejo user {username} (id {user['id']})")
    elif password:
        api.call("PATCH", f"/admin/users/{username}", {
            "login_name": username, "source_id": 0, "password": password,
            "must_change_password": False})
    return user["id"]


def create_people(api, s):
    ids = {p.username: ensure_user(api, p.username, p.email, p.legal_name)
           for p in PEOPLE}
    bot_password = secrets.token_urlsafe(24)
    ids[BOT] = ensure_user(api, BOT, f"{BOT}@demo.localhost",
                           "QMS signing service", password=bot_password)
    bot_auth = api.basic(BOT, bot_password)
    api.call("DELETE", f"/users/{BOT}/tokens/qms-signer", auth=bot_auth,
             allow=(404,))
    token = api.call("POST", f"/users/{BOT}/tokens", {
        "name": "qms-signer", "scopes": ["write:repository", "write:issue"]},
        auth=bot_auth)["sha1"]
    write_secret(s.state / "forgejo-bot-token", token + "\n")
    log("created the bot's token")
    auditor_password = secrets.token_urlsafe(24)
    ids[AUDITOR] = ensure_user(api, AUDITOR, f"{AUDITOR}@demo.localhost",
                               "Forgejo settings check",
                               password=auditor_password)
    auditor_auth = api.basic(AUDITOR, auditor_password)
    api.call("DELETE", f"/users/{AUDITOR}/tokens/forgejo-audit",
             auth=auditor_auth, allow=(404,))
    token = api.call("POST", f"/users/{AUDITOR}/tokens", {
        "name": "forgejo-audit",
        "scopes": ["read:repository", "read:organization", "read:user"]},
        auth=auditor_auth)["sha1"]
    write_secret(s.state / "forgejo-audit-token", token + "\n")
    log("created the settings check's read-only token")
    return ids


def create_org(api):
    api.call("POST", "/orgs", {"username": ORG, "full_name": "Demo institute",
                               "visibility": "public"}, allow=(422,))
    if api.call("GET", f"/repos/{ORG}/{REPO}", allow=(404,)) is None:
        api.call("POST", f"/orgs/{ORG}/repos", {
            "name": REPO, "default_branch": "main", "private": False,
            "description": "QMS documents (qms-signer demo)"})
        log(f"created {ORG}/{REPO}")
    existing = {t["name"]: t["id"]
                for t in api.call("GET", f"/orgs/{ORG}/teams")}
    for team, members in TEAMS.items():
        if team not in existing:
            existing[team] = api.call("POST", f"/orgs/{ORG}/teams", {
                "name": team, "permission": "write",
                "includes_all_repositories": False,
                "units": ["repo.code", "repo.pulls", "repo.issues"]})["id"]
        # The QMS repository only: a team for every repository would give
        # the bot the confirmer's repository too.
        api.call("PUT", f"/teams/{existing[team]}/repos/{ORG}/{REPO}")
        for member in members:
            api.call("PUT", f"/teams/{existing[team]}/members/{member}")
    if "auditors" not in existing:
        existing["auditors"] = api.call("POST", f"/orgs/{ORG}/teams", {
            "name": "auditors", "permission": "admin",
            "includes_all_repositories": False,
            "units": ["repo.code", "repo.pulls", "repo.issues"]})["id"]
    api.call("PUT", f"/teams/{existing['auditors']}/repos/{ORG}/{REPO}")
    api.call("PUT", f"/teams/{existing['auditors']}/members/{AUDITOR}")
    log("teams: " + ", ".join(f"{t} ({', '.join(m)})"
                              for t, m in TEAMS.items())
        + f", auditors ({AUDITOR}, admin of {REPO} only)")


# --- the repository ---------------------------------------------------------

def git(work, *args, author=None, auth=None):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    if auth:
        # Credentials go in the environment, never on the command line or
        # into .git/config.
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                   GIT_CONFIG_VALUE_0=f"Authorization: {auth}")
    name, email = author or ("QMS setup", "setup@demo.localhost")
    env.update(GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=email,
               GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=email)
    out = subprocess.run(["git", "-C", str(work), *args], env=env,
                         capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"setup: git {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout.strip()


def service_key(s):
    key = s.state / "service-key"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                        "qms-signing-service", "-f", str(key)], check=True)
        log("generated the service's SSH signing key")
    return " ".join(key.with_suffix(".pub").read_text().split()[:2])


def confirmer_key(s):
    """The confirmer's key: made here for the demo, and kept apart from
    the signing service's state."""
    s.confirm_state.mkdir(parents=True, exist_ok=True)
    key = s.confirm_state / "confirmer-key"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                        "qms-login-confirmer", "-f", str(key)], check=True)
        log("generated the confirmer's SSH key")
    return " ".join(key.with_suffix(".pub").read_text().split()[:2])


def registry(ids, s, today):
    people = []
    for p in PEOPLE:
        people.append({
            "id": p.person_id, "legal_name": p.legal_name, "email": p.email,
            "forge": {"user_id": ids[p.username], "username": p.username},
            "identities": [
                {"method": "oidc", "iss": s.issuer, "sub": p.keycloak_id},
                {"method": "saml", "issuer": s.issuer,
                 "attribute": "kc_user_id", "value": p.keycloak_id},
            ],
            "roles": [{"role": r, "kinds": k} for r, k in p.roles],
            "training_ref": f"TR-{p.username}",
            "credentials_ref": f"CV-{p.username}",
            "valid_from": today.isoformat(),
        })
    return {"version": 1, "people": people}


def dump(data):
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def push_repository(s, ids, pub_key, confirmer_pub, today):
    work = s.state / "seed-work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    git(work, "init", "-q", "-b", "main")
    auth = Forgejo(s.forgejo, s.admin_user, s.admin_password).basic(
        s.admin_user, s.admin_password)
    git(work, "remote", "add", "origin", f"{s.forgejo}/{ORG}/{REPO}.git")
    remote = git(work, "ls-remote", "origin", auth=auth)
    if "refs/heads/main" in remote:
        git(work, "fetch", "-q", "origin", "main", auth=auth)
        git(work, "checkout", "-q", "-B", "main", "FETCH_HEAD")
        log("main exists already; keeping it")
    else:
        files = {
            "README.md": README,
            ".qms/policy.yaml": dump({**POLICY, "login_systems": [
                {"method": "oidc", "issuer": s.issuer,
                 "client_id": "qms-signer-oidc"},
                {"method": "saml", "entity_id": s.issuer,
                 "metadata_url":
                     f"{s.issuer}/protocol/saml/descriptor",
                 "sp_entity_id": "qms-signer-saml"}]}),
            ".qms/signers.yaml": dump(registry(ids, s, today)),
            ".qms/allowed_signers":
                f'qms-signing-service namespaces="git",valid-after='
                f'"{today:%Y%m%d}000000Z" {pub_key}\n'
                f'qms-login-confirmer namespaces="qms-login-key",'
                f'valid-after="{today:%Y%m%d}000000Z" {confirmer_pub}\n',
            ".qms/tsa-roots.pem": s.tsa_root.read_text(),
        }
        for path, text in files.items():
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text(text)
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "Genesis: the .qms/ files")
        git(work, "push", "-q", "origin", "main", auth=auth)
        log("pushed main: README and .qms/ (the genesis commit)")
    genesis = git(work, "rev-parse", "main")

    if "refs/heads/first-release" not in remote:
        git(work, "checkout", "-q", "-b", "first-release")
        effective = (today + timedelta(days=7)).isoformat()
        for path, data in release_files(s.bundle, effective).items():
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_bytes(data)
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "First release of the QMS",
            author=("Alice Smith", "alice@demo.localhost"))
        git(work, "push", "-q", "origin", "first-release", auth=auth)
        log("pushed first-release: QM-001 and SOP-001 to SOP-016")
    return work, genesis


def wait_for_branches(api, names, timeout=120):
    """Forgejo processes pushes in the background; until it has, the
    repository counts as empty and its pull requests are hidden."""
    end = time.time() + timeout
    while True:
        repo = api.call("GET", f"/repos/{ORG}/{REPO}")
        have = {b["name"] for b in api.call(
            "GET", f"/repos/{ORG}/{REPO}/branches", allow=(404,)) or []}
        if not repo["empty"] and set(names) <= have:
            return
        if time.time() > end:
            sys.exit(f"setup: Forgejo has not processed the push of {names}")
        time.sleep(1)


def open_pull_request(api):
    wait_for_branches(api, ["main", "first-release"])
    for pr in api.call("GET", f"/repos/{ORG}/{REPO}/pulls?state=open"):
        if pr["head"]["ref"] == "first-release":
            return pr["number"]
    pr = api.call("POST", f"/repos/{ORG}/{REPO}/pulls", {
        "head": "first-release", "base": "main",
        "title": "First release of the QMS",
        "body": "QM-001 and SOP-001 to SOP-016, revision 1.  Each needs "
                "its Author, Approver and QA Representative to sign."},
        sudo="alice")
    log(f"opened pull request #{pr['number']} as alice")
    return pr["number"]


def protect(api):
    base = f"/repos/{ORG}/{REPO}"
    have = {t["name_pattern"] for t in api.call("GET",
                                                f"{base}/tag_protections")}
    for pattern in ("sig/*", "ts/*", "ev/*", "audit/*"):
        if pattern not in have:
            api.call("POST", f"{base}/tag_protections", {
                "name_pattern": pattern, "whitelist_usernames": [BOT]})
    rules = {r["rule_name"] for r in api.call("GET",
                                              f"{base}/branch_protections")}
    if "main" not in rules:
        api.call("POST", f"{base}/branch_protections", {
            "rule_name": "main", "enable_push": False,
            "enable_status_check": True,
            "status_check_contexts": ["qms/signatures"],
            "block_on_outdated_branch": True, "apply_to_admins": True,
            "enable_merge_whitelist": True, "merge_whitelist_teams": ["qa"]})
    # Merge styles that add one commit per pull request to main's
    # first-parent history.  Rebase and fast-forward, and fast-forward only,
    # would put every draft commit, and the bot's, on main itself.  A merged
    # pull request's branch is no longer needed (WI-001).
    api.call("PATCH", base, {
        "allow_merge_commits": True, "allow_rebase_explicit": True,
        "allow_squash_merge": True, "allow_rebase": False,
        "allow_fast_forward_only_merge": False,
        "default_merge_style": "merge",
        "default_delete_branch_after_merge": True})
    log("protected sig/*, ts/*, ev/*, audit/* (only the bot) and main (status "
        "qms/signatures, up to date, only qa merges); merge styles: merge "
        "commit, rebase then merge commit, squash; branches are deleted "
        "after merge by default")


def hook_and_oauth_app(api, s):
    base = f"/repos/{ORG}/{REPO}"
    url = f"{s.signer}/hooks/forgejo"
    for hook in api.call("GET", f"{base}/hooks"):
        if hook["config"].get("url") == url:
            api.call("DELETE", f"{base}/hooks/{hook['id']}")
    secret = secrets.token_hex(32)
    api.call("POST", f"{base}/hooks", {
        "type": "forgejo", "active": True,
        "config": {"url": url, "content_type": "json", "secret": secret},
        "events": ["push", "pull_request", "pull_request_sync"]})
    write_secret(s.state / "webhook-secret", secret + "\n")
    for app in api.call("GET", "/user/applications/oauth2"):
        if app["name"] == "qms-signer":
            api.call("DELETE", f"/user/applications/oauth2/{app['id']}")
    app = api.call("POST", "/user/applications/oauth2", {
        "name": "qms-signer", "confidential_client": True,
        "redirect_uris": [f"{s.signer_public}/auth/forgejo/callback"]})
    write_secret(s.state / "forgejo-oauth2-secret", app["client_secret"] + "\n")
    write_secret(s.state / "oidc-client-secret", s.oidc_secret + "\n")
    log(f"added the webhook ({url}) and the OAuth2 application")
    return app["client_id"]


# --- the confirmer of login-system keys --------------------------------------

def confirmer(api, s, pins):
    """What the forge's administrator sets up: the confirmer's account and
    repository, its workflow, secrets and runner token, and the bot's team
    there, which may start workflows and nothing else."""
    base, qms = f"/repos/{ORG}/{CONFIRM_REPO}", f"/repos/{ORG}/{REPO}"
    password = secrets.token_urlsafe(24)
    ensure_user(api, CONFIRMER, f"{CONFIRMER}@demo.localhost",
                "Confirmer of login-system keys", password=password)
    auth = api.basic(CONFIRMER, password)
    api.call("DELETE", f"/users/{CONFIRMER}/tokens/qms-confirm", auth=auth,
             allow=(404,))
    token = api.call("POST", f"/users/{CONFIRMER}/tokens", {
        "name": "qms-confirm", "scopes": ["write:repository"]},
        auth=auth)["sha1"]
    # In the QMS repository the confirmer pushes loginkey/ tags, and only
    # it may; no workflow runs there.
    api.call("PUT", f"{qms}/collaborators/{CONFIRMER}",
             {"permission": "write"})
    api.call("PATCH", qms, {"has_actions": False})
    have = {t["name_pattern"] for t in api.call("GET",
                                                f"{qms}/tag_protections")}
    if "loginkey/*" not in have:
        api.call("POST", f"{qms}/tag_protections", {
            "name_pattern": "loginkey/*",
            "whitelist_usernames": [CONFIRMER]})

    if api.call("GET", base, allow=(404,)) is None:
        api.call("POST", f"/orgs/{ORG}/repos", {
            "name": CONFIRM_REPO, "default_branch": "main", "private": True,
            "auto_init": True,
            "description": "Confirms login-system keys for qms-signer"})
    api.call("PATCH", base, {"has_actions": True})
    template = (Path(__file__).resolve().parents[2]
                / "deploy/confirm/confirm.yml").read_text()
    command = s.confirm_bin
    if s.xmlsec1:
        command += f" --xmlsec {s.xmlsec1}"
    if s.keycloak != s.keycloak_public:
        # The demo's Keycloak is not reachable by its public name from the
        # runner (the address split of docs/phase0.md).
        command += f" --rewrite {s.keycloak_public}={s.keycloak}"
    workflow = (template.replace("__FORGE_URL__", s.forgejo)
                .replace("__CONFIRMER_ACCOUNT__", CONFIRMER)
                .replace("__TSA_URL__", s.tsa)
                .replace("__QMS_CONFIRM__", command))
    for path, text in ((".forgejo/workflows/confirm.yml", workflow),
                       (f"pins/{ORG}/{REPO}.toml", pins.to_toml())):
        if api.call("GET", f"{base}/contents/{path}", allow=(404,)) is None:
            api.call("POST", f"{base}/contents/{path}", {
                "content": base64.b64encode(text.encode()).decode(),
                "message": f"Add {path}"})
    key = (s.confirm_state / "confirmer-key").read_text()
    for name, value in (("CONFIRMER_SSH_KEY", key),
                        ("CONFIRMER_TOKEN", token)):
        api.call("PUT", f"{base}/actions/secrets/{name}", {"data": value})

    teams = {t["name"]: t["id"] for t in api.call("GET", f"/orgs/{ORG}/teams")}
    if "dispatchers" not in teams:
        teams["dispatchers"] = api.call("POST", f"/orgs/{ORG}/teams", {
            "name": "dispatchers", "permission": "write",
            "includes_all_repositories": False, "units": ["repo.actions"],
            "units_map": {"repo.actions": "write"}})["id"]
    api.call("PUT", f"/teams/{teams['dispatchers']}/repos/{ORG}/"
             f"{CONFIRM_REPO}")
    api.call("PUT", f"/teams/{teams['dispatchers']}/members/{BOT}")
    api.call("PUT", f"/teams/{teams['auditors']}/repos/{ORG}/{CONFIRM_REPO}")
    registration = api.call(
        "GET", f"{base}/actions/runners/registration-token")["token"]
    write_secret(s.confirm_state / "runner-token", registration + "\n")
    log(f"the confirmer: account {CONFIRMER}, repository {ORG}/"
        f"{CONFIRM_REPO} with its workflow, pins and secrets; {BOT} may "
        "start its workflow and nothing else; loginkey/* protected; "
        f"Actions off for {REPO}")


# --- qms-signer's configuration ----------------------------------------------

def write_config(s, pins, client_id):
    (s.state / "pins.toml").write_text(pins.to_toml())
    blobs = "\n".join(f'"{p}" = "{pins.blobs[p]}"' for p in QMS_FILES)
    state = s.state
    xmlsec = f'\nxmlsec_binary = "{s.xmlsec1}"' if s.xmlsec1 else ""
    config = f"""\
# qms-signer configuration for the demo, written by the setup step.

[service]
base_url = "{s.signer_public}"
state_dir = "{state}"
secret_key_file = "{state}/secret-key"
cookie_name = "qms_signer_session"

[forgejo]
url = "{s.forgejo_public}"
internal_url = "{s.forgejo}"
bot_user = "{BOT}"
token_file = "{state}/forgejo-bot-token"
webhook_secret_file = "{state}/webhook-secret"
oauth2_client_id = "{client_id}"
oauth2_client_secret_file = "{state}/forgejo-oauth2-secret"

[[repo]]
full_name = "{ORG}/{REPO}"
branch = "main"
genesis_commit = "{pins.genesis_commit}"

[repo.genesis_blobs]
{blobs}

[signing]
key_file = "{state}/service-key"
principal = "qms-signing-service"
tagger = "qms-signer <qms-signer@demo.localhost>"

[tsa]
urls = ["{s.tsa}"]

[auth]
enabled = ["oidc", "saml"]

[auth.oidc]
issuer = "{s.issuer}"
internal_url = "{s.keycloak}/realms/demo"
client_id = "qms-signer-oidc"
client_secret_file = "{state}/oidc-client-secret"

[auth.saml]
sp_entity_id = "qms-signer-saml"
idp_entity_id = "{s.issuer}"
idp_metadata_url = "{s.keycloak}/realms/demo/protocol/saml/descriptor"
subject_attribute = "kc_user_id"{xmlsec}

[notify]
smtp_host = "{s.smtp_host}"
smtp_port = {s.smtp_port}
from = "qms-signer@demo.localhost"
qa = ["carol@demo.localhost"]
security = ["security@demo.localhost"]

[timing]
pr_sweep_s = {s.pr_sweep_s}
main_check_s = {s.main_check_s}

[audit]
anchor_interval_days = 1
anchor_only_with_activity = true

[forgejo_audit]
interval_days = 7
token_file = "{state}/forgejo-audit-token"

[backup]
interval_days = 1
folder = "{state}/backups"
keep = 14

[confirm]
repository = "{ORG}/{CONFIRM_REPO}"
workflow = "confirm.yml"
account = "{CONFIRMER}"
"""
    (s.state / "config.toml").write_text(config)
    if not (s.state / "secret-key").exists():
        write_secret(s.state / "secret-key", secrets.token_hex(32) + "\n")
    log(f"wrote {s.state}/config.toml and pins.toml")


def main():
    s = Settings()
    s.state.mkdir(parents=True, exist_ok=True)
    marker = s.state / "setup-done.json"
    if marker.exists():
        log(f"already done ({marker}); remove the state to start again")
        return 0
    wait_for(f"{s.forgejo}/api/v1/version", "Forgejo")
    wait_for(f"{s.keycloak}/realms/demo", "Keycloak")
    wait_for(f"{s.tsa}/certchain", "the TSA")
    log("Forgejo, Keycloak and the TSA are up")

    api = Forgejo(s.forgejo, s.admin_user, s.admin_password)
    today = datetime.now(timezone.utc).date()
    ids = create_people(api, s)
    create_org(api)
    pub_key = service_key(s)
    work, genesis = push_repository(s, ids, pub_key, confirmer_key(s), today)
    number = open_pull_request(api)
    protect(api)
    client_id = hook_and_oauth_app(api, s)
    pins = pins_at(Repo(work), genesis)
    confirmer(api, s, pins)
    write_config(s, pins, client_id)
    marker.write_text(json.dumps({
        "genesis_commit": genesis, "pull_request": number,
        "forgejo_user_ids": ids}, indent=2) + "\n")
    log(f"done: pull request #{number} is waiting for signatures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
