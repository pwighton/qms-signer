"""M8 part 1: the Forgejo Actions facts the confirming workflow depends on.

Usage: forgejo_actions.py <forgejo binary> <forgejo-runner binary>
                          <empty work folder> [port]

Starts a fresh Forgejo with Actions on and two runners that run jobs on
the host (no containers), then checks each fact and prints PASS or FAIL.
"INFO" lines record behaviour the plan needs to know about.

The cast:
- `spike-admin`, the site admin: the forge administrator;
- `qms-bot`, with write access to the QMS repository only: qms-signer's
  bot, whose token the qms-signer administrator holds;
- `qms-confirmer`, the account the confirming workflow pushes as;
- `demo/qms`, the QMS repository, and `demo/qms-confirm`, a separate
  repository for the workflow, which the bot cannot see.

Runner A serves only `demo/qms` and runner B only `demo/qms-confirm`.
Jobs leave their results as files in <work>/out, named by the runner that
ran them.
"""

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import requests

ORG, QMS, CONFIRM = "demo", "qms", "qms-confirm"
ADMIN, BOT, CONFIRMER = "spike-admin", "qms-bot", "qms-confirmer"
PASSWORD = "spike-password-1"
SECRET = "confirmer-key-" + secrets.token_hex(8)
failures = 0
procs = []


def report(ok, name, detail=""):
    global failures
    if ok is None:
        tag = "INFO"
    else:
        tag = "PASS" if ok else "FAIL"
        failures += 0 if ok else 1
    print(f"{tag}  {name}{'  ' + str(detail) if detail else ''}", flush=True)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def sh(*args, cwd=None, check=True, env=None):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True,
                       env={**os.environ, **(env or {})})
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}\n{r.stdout}{r.stderr}")
    return r


def wait_for(pred, timeout, every=2):
    end = time.time() + timeout
    while time.time() < end:
        value = pred()
        if value:
            return value
        time.sleep(every)
    return None


def workflow(trigger, mark, extra=""):
    """A workflow whose one job writes `mark` and the secret's SHA-256 to
    <out>/<runner>-<mark>.txt."""
    return f"""on:
{trigger}
jobs:
  job:
    runs-on: host
    steps:
      - env:
          KEY: ${{{{ secrets.CONFIRMER_KEY }}}}
          TOKEN: ${{{{ secrets.CONFIRMER_TOKEN }}}}
        run: |
          set -eu
          digest=$(printf %s "$KEY" | sha256sum | cut -d' ' -f1)
          echo "the key is $KEY"
{extra}
          echo "$digest" > "$SPIKE_OUT/$SPIKE_RUNNER-{mark}.txt"
"""


def main():
    forgejo_bin, runner_bin = sys.argv[1], sys.argv[2]
    work = Path(sys.argv[3]).resolve()
    port = int(sys.argv[4]) if len(sys.argv) > 4 else 13900
    base = f"http://127.0.0.1:{port}"
    out = work / "out"
    for d in ("custom/conf", "data", "log", "out"):
        (work / d).mkdir(parents=True, exist_ok=True)
    ini = work / "custom/conf/app.ini"
    ini.write_text(f"""APP_NAME = Actions spike
RUN_USER = {os.environ.get('USER') or sh('id', '-un').stdout.strip()}
RUN_MODE = prod
WORK_PATH = {work}

[server]
HTTP_ADDR = 127.0.0.1
HTTP_PORT = {port}
DOMAIN = 127.0.0.1
ROOT_URL = {base}/
DISABLE_SSH = true
START_SSH_SERVER = false
OFFLINE_MODE = true
APP_DATA_PATH = {work}/data

[database]
DB_TYPE = sqlite3
PATH = {work}/data/forgejo.db

[repository]
ROOT = {work}/repos
DEFAULT_BRANCH = main

[security]
INSTALL_LOCK = true
SECRET_KEY = {secrets.token_hex(32)}

[service]
ENABLE_BASIC_AUTHENTICATION = true
DISABLE_REGISTRATION = true

[mailer]
ENABLED = false

[log]
MODE = file
LEVEL = Info
ROOT_PATH = {work}/log

[actions]
ENABLED = true
""")

    def forgejo(*args):
        return sh(forgejo_bin, "-c", ini, "-w", work, *args)

    forgejo("migrate")
    forgejo("admin", "user", "create", "--admin", "--username", ADMIN,
            "--password", PASSWORD, "--email", f"{ADMIN}@spike.localhost",
            "--must-change-password=false")
    procs.append(subprocess.Popen(
        [forgejo_bin, "-c", ini, "-w", work, "web"],
        stdout=open(work / "log/web.out", "w"), stderr=subprocess.STDOUT))

    def up():
        try:
            return requests.get(f"{base}/api/v1/version", timeout=2).ok
        except requests.RequestException:
            return False
    if not wait_for(up, 60, 1):
        raise RuntimeError("Forgejo did not start")
    version = requests.get(f"{base}/api/v1/version").json()["version"]
    report(None, "Forgejo version", version)
    report(None, "Runner version",
           sh(runner_bin, "--version").stdout.strip())

    def api(method, path, user=ADMIN, ok=True, **kw):
        r = requests.request(method, f"{base}/api/v1{path}",
                             auth=(user, PASSWORD), timeout=30, **kw)
        if ok and not r.ok:
            raise RuntimeError(f"{method} {path}: {r.status_code} {r.text}")
        return r

    for name in (BOT, CONFIRMER):
        api("POST", "/admin/users", json={
            "username": name, "password": PASSWORD,
            "email": f"{name}@spike.localhost",
            "must_change_password": False})
    api("POST", "/orgs", json={"username": ORG, "visibility": "private"})
    for repo in (QMS, CONFIRM):
        api("POST", f"/orgs/{ORG}/repos", json={
            "name": repo, "private": True, "auto_init": True,
            "default_branch": "main"})
    api("PUT", f"/repos/{ORG}/{QMS}/collaborators/{BOT}",
        json={"permission": "write"})
    api("PUT", f"/repos/{ORG}/{QMS}/collaborators/{CONFIRMER}",
        json={"permission": "write"})
    api("PATCH", f"/repos/{ORG}/{QMS}", json={"has_actions": True})
    api("PATCH", f"/repos/{ORG}/{CONFIRM}", json={"has_actions": True})
    token = api("POST", f"/users/{CONFIRMER}/tokens", user=CONFIRMER, json={
        "name": "spike", "scopes": ["write:repository"]}).json()["sha1"]
    for repo in (QMS, CONFIRM):
        for name, value in (("CONFIRMER_KEY", SECRET),
                            ("CONFIRMER_TOKEN", token)):
            api("PUT", f"/repos/{ORG}/{repo}/actions/secrets/{name}",
                json={"data": value})

    # --- runners: A for demo/qms only, B for demo/qms-confirm only --------
    def runner(letter, scope):
        home = work / f"runner-{letter}"
        home.mkdir()
        secret = secrets.token_hex(20)
        forgejo("forgejo-cli", "actions", "register", "--secret", secret,
                "--scope", scope, "--name", f"runner-{letter}",
                "--labels", "host")
        config = sh(runner_bin, "generate-config").stdout
        cfg = home / "config.yml"
        cfg.write_text(config)
        sh(runner_bin, "-c", cfg, "create-runner-file", "--instance", base,
           "--secret", secret, "--name", f"runner-{letter}", cwd=home)
        runner_file = home / ".runner"
        data = json.loads(runner_file.read_text())
        data["labels"] = ["host:host"]
        runner_file.write_text(json.dumps(data))
        procs.append(subprocess.Popen(
            [runner_bin, "-c", cfg, "daemon"], cwd=home,
            env={**os.environ, "SPIKE_OUT": str(out),
                 "SPIKE_RUNNER": letter, "HOME": str(home)},
            stdout=open(home / "daemon.out", "w"),
            stderr=subprocess.STDOUT))

    runner("A", f"{ORG}/{QMS}")
    runner("B", f"{ORG}/{CONFIRM}")

    def git_url(user, repo):
        return f"http://{user}:{PASSWORD}@127.0.0.1:{port}/{ORG}/{repo}.git"

    def clone(user, repo):
        path = work / f"clone-{user}-{repo}"
        sh("git", "clone", "-q", git_url(user, repo), path)
        for k, v in (("user.name", user),
                     ("user.email", f"{user}@spike.localhost")):
            sh("git", "config", k, v, cwd=path)
        return path

    def commit_workflow(path, text, message):
        wf = path / ".forgejo/workflows/confirm.yml"
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text(text)
        sh("git", "add", "-A", cwd=path)
        sh("git", "commit", "-q", "-m", message, cwd=path)

    def ran(name):
        f = out / name
        return f.read_text().strip() if f.exists() else None

    # --- 1. a pushed tag runs the tagged commit's workflow -----------------
    tags = "  push:\n    tags: ['audit/**']"
    admin_qms = clone(ADMIN, QMS)
    commit_workflow(admin_qms, workflow(tags, "main"), "The real workflow")
    sh("git", "push", "-q", "origin", "main", cwd=admin_qms)
    sh("git", "tag", "audit/ok", cwd=admin_qms)
    sh("git", "push", "-q", "origin", "audit/ok", cwd=admin_qms)
    got = wait_for(lambda: ran("A-main.txt"), 90)
    report(got == sha(SECRET), "Actions run a job on the host, with a "
           "repository secret, in this sandbox", f"runner A, {got and 'ok'}")

    bot_qms = clone(BOT, QMS)
    commit_workflow(bot_qms, workflow(tags, "evil"), "The bot's workflow")
    sh("git", "tag", "audit/evil", cwd=bot_qms)
    # Only the tag is pushed: the commit is on no branch.
    sh("git", "push", "-q", "origin", "audit/evil", cwd=bot_qms)
    got = wait_for(lambda: ran("A-evil.txt"), 60)
    report(None, "A tag pushed by the bot, on a commit of its own, runs "
           "that commit's workflow", "yes" if got else "no")
    report(None, "... and that workflow reads the repository's secrets",
           "yes" if got == sha(SECRET) else "no")

    # --- 2. with Actions off for the QMS repository, nothing runs ----------
    api("PATCH", f"/repos/{ORG}/{QMS}", json={"has_actions": False})
    commit_workflow(bot_qms, workflow(tags, "evil2"), "Another")
    sh("git", "tag", "audit/evil2", cwd=bot_qms)
    sh("git", "push", "-q", "origin", "audit/evil2", cwd=bot_qms)
    r = api("PATCH", f"/repos/{ORG}/{QMS}", user=BOT, ok=False,
            json={"has_actions": True})
    report(r.status_code in (403, 404), "The bot cannot switch Actions on "
           "for the QMS repository", r.status_code)
    time.sleep(45)
    report(ran("A-evil2.txt") is None, "With Actions off for the QMS "
           "repository, the bot's tag runs nothing")

    # --- 3. the bot cannot reach the workflow's repository -----------------
    for method, path, what in (
            ("GET", "", "see the repository"),
            ("GET", "/actions/secrets", "list its secrets"),
            ("PUT", "/actions/secrets/CONFIRMER_KEY", "set a secret"),
            ("POST", "/actions/workflows/confirm.yml/dispatches",
             "start its workflow"),
            ("GET", "/actions/tasks", "list its jobs")):
        r = api(method, f"/repos/{ORG}/{CONFIRM}{path}", user=BOT, ok=False,
                json={"data": "x", "ref": "main"} if method != "GET" else None)
        report(r.status_code in (403, 404), f"The bot cannot {what} of "
               f"{CONFIRM}", r.status_code)
    r = sh("git", "ls-remote", git_url(BOT, CONFIRM), check=False)
    report(r.returncode != 0, f"The bot cannot fetch {CONFIRM} with git")

    # --- 4. protected tags: who may push which ------------------------------
    for pattern, who in (("loginkey/*", CONFIRMER), ("sig/*", BOT),
                         ("audit/*", BOT)):
        api("POST", f"/repos/{ORG}/{QMS}/tag_protections", json={
            "name_pattern": pattern, "whitelist_usernames": [who]})
    conf_qms = clone(CONFIRMER, QMS)
    sh("git", "tag", "loginkey/by-bot", cwd=bot_qms)
    r = sh("git", "push", "origin", "loginkey/by-bot", cwd=bot_qms,
           check=False)
    report(r.returncode != 0, "The bot cannot push a loginkey/ tag")
    sh("git", "tag", "sig/by-confirmer", cwd=conf_qms)
    r = sh("git", "push", "origin", "sig/by-confirmer", cwd=conf_qms,
           check=False)
    report(r.returncode != 0, "The confirmer cannot push a sig/ tag")

    # --- 5. a scheduled workflow in the separate repository ----------------
    key = work / "confirmer_ed25519"
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "confirmer",
       "-f", key)
    api("PUT", f"/repos/{ORG}/{CONFIRM}/actions/secrets/CONFIRMER_SSH_KEY",
        json={"data": key.read_text()})
    extra = f"""          tmp=$(mktemp -d)
          umask 077
          printf '%s\\n' "$SSH_KEY" > "$tmp/key"
          git clone -q "http://{CONFIRMER}:$TOKEN@127.0.0.1:{port}/{ORG}/{QMS}.git" "$tmp/qms"
          cd "$tmp/qms"
          git config user.name {CONFIRMER}
          git config user.email {CONFIRMER}@spike.localhost
          git config gpg.format ssh
          git config user.signingkey "$tmp/key"
          blob=$(echo "a confirmed key" | git hash-object -w --stdin)
          git tag -s -m "QMS-Login-Key: 1" loginkey/spike "$blob"
          git push -q origin loginkey/spike
          rm -rf "$tmp\""""
    text = workflow("  schedule:\n    - cron: '* * * * *'", "sched", extra)
    text = text.replace(
        "          TOKEN:", "          SSH_KEY: ${{ secrets.CONFIRMER_SSH_KEY"
        " }}\n          TOKEN:")
    admin_conf = clone(ADMIN, CONFIRM)
    commit_workflow(admin_conf, text, "The confirming workflow")
    sh("git", "push", "-q", "origin", "main", cwd=admin_conf)
    started = time.time()
    got = wait_for(lambda: ran("B-sched.txt"), 200)
    report(got == sha(SECRET), "A scheduled workflow in the separate "
           "repository runs with its secrets",
           f"runner B, after {int(time.time() - started)} s")
    sh("git", "fetch", "-q", "--tags", "origin", cwd=admin_qms, check=False)
    r = sh("git", "cat-file", "-p", "loginkey/spike", cwd=admin_qms,
           check=False)
    report(r.returncode == 0 and "BEGIN SSH SIGNATURE" in r.stdout,
           "... and pushes a signed loginkey/ tag to the QMS repository",
           r.stdout.splitlines()[1] if r.returncode == 0 else r.stderr[:200])
    if r.returncode == 0:
        signers = work / "allowed_signers"
        signers.write_text(f"{CONFIRMER}@spike.localhost "
                           + key.with_suffix(".pub").read_text())
        v = sh("git", "-c", f"gpg.ssh.allowedSignersFile={signers}",
               "verify-tag", "loginkey/spike", cwd=admin_qms, check=False)
        report(v.returncode == 0, "... which verifies against the "
               "confirmer's public key")
    report(not list(out.glob("A-sched*")) and not list(out.glob("B-evil*"))
           and not list(out.glob("B-main*")),
           "Each runner ran only its own repository's jobs",
           sorted(p.name for p in out.iterdir()))

    # --- 6. what the logs and the runner's host keep ------------------------
    leaked = [str(p.relative_to(work)) for p in work.rglob("*")
              if p.is_file() and "runner-" in str(p)
              and SECRET.encode() in p.read_bytes()]
    report(None, "Files under the runners' folders that hold the secret",
           leaked or "none")
    logs = [p for p in (work / "data").rglob("*") if p.is_file()
            and "actions_log" in str(p)]
    texts = [subprocess.run(["zstd", "-dc", p], capture_output=True).stdout
             if p.suffix == ".zst" else p.read_bytes() for p in logs]
    echoed = sum(b"the key is" in t for t in texts)
    plain = sum(SECRET.encode() in t for t in texts)
    report(echoed == len(logs) > 0 and plain == 0, "Forgejo's stored job "
           "logs show the echoed secret as ***", f"{len(logs)} logs, "
           f"{plain} with the secret in plain text")
    print(f"\n{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        code = main()
    finally:
        for p in procs:
            p.terminate()
    sys.exit(code)
