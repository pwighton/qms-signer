"""Can the bot start the confirming workflow without being able to read its
secrets or change it?  The bot is in a team with write access to the
workflow repository's Actions unit only."""
import json, os, secrets, subprocess, sys, time
from pathlib import Path
import requests
F, R, work, port = sys.argv[1], sys.argv[2], Path(sys.argv[3]).resolve(), 13920
base = f"http://127.0.0.1:{port}"; PW = "spike-password-1"; out = work / "out"
for d in ("custom/conf", "data", "log", "out", "runner"): (work / d).mkdir(parents=True)
ini = work / "custom/conf/app.ini"
ini.write_text(f"""RUN_USER = {os.environ['USER']}
WORK_PATH = {work}
[server]
HTTP_ADDR = 127.0.0.1
HTTP_PORT = {port}
ROOT_URL = {base}/
DISABLE_SSH = true
OFFLINE_MODE = true
[database]
DB_TYPE = sqlite3
PATH = {work}/data/forgejo.db
[repository]
ROOT = {work}/repos
DEFAULT_BRANCH = main
[security]
INSTALL_LOCK = true
[service]
ENABLE_BASIC_AUTHENTICATION = true
[log]
MODE = file
ROOT_PATH = {work}/log
[actions]
ENABLED = true
""")
def sh(*a, cwd=None, check=True, env=None):
    r = subprocess.run([str(x) for x in a], cwd=cwd, capture_output=True, text=True, env={**os.environ, **(env or {})})
    if check and r.returncode: raise RuntimeError(f"{a}\n{r.stdout}{r.stderr}")
    return r
fj = lambda *a: sh(F, "-c", ini, "-w", work, *a)
fj("migrate"); fj("admin", "user", "create", "--admin", "--username", "adm", "--password", PW, "--email", "a@x.localhost", "--must-change-password=false")
procs = [subprocess.Popen([F, "-c", ini, "-w", work, "web"], stdout=open(work / "log/web.out", "w"), stderr=subprocess.STDOUT)]
try:
    for _ in range(60):
        try:
            if requests.get(f"{base}/api/v1/version", timeout=2).ok: break
        except requests.RequestException: time.sleep(1)
    def api(m, p, user="adm", ok=True, **kw):
        r = requests.request(m, f"{base}/api/v1{p}", auth=(user, PW), timeout=30, **kw)
        if ok and not r.ok: raise RuntimeError(f"{m} {p}: {r.status_code} {r.text}")
        return r
    api("POST", "/admin/users", json={"username": "qms-bot", "password": PW, "email": "b@x.localhost", "must_change_password": False})
    api("POST", "/orgs", json={"username": "demo", "visibility": "private"})
    api("POST", "/orgs/demo/repos", json={"name": "qms-confirm", "private": True, "auto_init": True, "default_branch": "main"})
    api("PATCH", "/repos/demo/qms-confirm", json={"has_actions": True})
    team = api("POST", "/orgs/demo/teams", json={"name": "dispatchers", "permission": "write", "includes_all_repositories": False,
        "units": ["repo.actions"], "units_map": {"repo.actions": "write"}}).json()
    print("INFO team units", team.get("units"), team.get("units_map"))
    api("PUT", f"/teams/{team['id']}/members/qms-bot"); api("PUT", f"/teams/{team['id']}/repos/demo/qms-confirm")
    SECRET = "key-" + secrets.token_hex(8)
    api("PUT", "/repos/demo/qms-confirm/actions/secrets/CONFIRMER_KEY", json={"data": SECRET})
    sec = secrets.token_hex(20)
    fj("forgejo-cli", "actions", "register", "--secret", sec, "--scope", "demo/qms-confirm", "--name", "r", "--labels", "host")
    home = work / "runner"; cfg = home / "config.yml"; cfg.write_text(sh(R, "generate-config").stdout)
    sh(R, "-c", cfg, "create-runner-file", "--instance", base, "--secret", sec, "--name", "r", cwd=home)
    d = json.loads((home / ".runner").read_text()); d["labels"] = ["host:host"]; (home / ".runner").write_text(json.dumps(d))
    procs.append(subprocess.Popen([R, "-c", cfg, "daemon"], cwd=home, env={**os.environ, "OUT": str(out), "HOME": str(home)}, stdout=open(home / "d.out", "w"), stderr=subprocess.STDOUT))
    url = lambda u: f"http://{u}:{PW}@127.0.0.1:{port}/demo/qms-confirm.git"
    c = work / "c"; sh("git", "clone", "-q", url("adm"), c)
    wf = c / ".forgejo/workflows/confirm.yml"; wf.parent.mkdir(parents=True)
    wf.write_text("""on:
  workflow_dispatch:
jobs:
  job:
    runs-on: host
    steps:
      - env:
          KEY: ${{ secrets.CONFIRMER_KEY }}
        run: |
          echo "the key is $KEY"
          echo "ran $(date +%s) ref=${{ github.ref }} actor=${{ github.actor }}" >> "$OUT/runs.txt"
""")
    sh("git", "-c", "user.name=a", "-c", "user.email=a@x", "add", "-A", cwd=c); sh("git", "-c", "user.name=a", "-c", "user.email=a@x", "commit", "-qm", "wf", cwd=c); sh("git", "push", "-q", "origin", "main", cwd=c)
    def rep(ok, name, detail=""): print(("PASS" if ok else "FAIL") if ok is not None else "INFO", name, detail, flush=True)
    r = api("POST", "/repos/demo/qms-confirm/actions/workflows/confirm.yml/dispatches", user="qms-bot", ok=False, json={"ref": "main"})
    rep(r.status_code in (201, 204), "the bot can start the workflow", r.status_code)
    runs = out / "runs.txt"
    for _ in range(45):
        if runs.exists(): break
        time.sleep(2)
    rep(runs.exists(), "... and it runs", runs.read_text().strip() if runs.exists() else "")
    for m, p, what, body in (("GET", "/actions/secrets", "list secrets", None), ("PUT", "/actions/secrets/X", "set a secret", {"data": "x"}),
                             ("GET", "/contents/.forgejo/workflows/confirm.yml", "read the workflow file", None),
                             ("PUT", "/contents/.forgejo/workflows/evil.yml", "add a workflow by the API", {"content": "eA==", "message": "x"}),
                             ("GET", "/actions/tasks", "list jobs", None), ("GET", "/actions/runs", "list runs", None),
                             ("GET", "", "see the repository", None), ("GET", "/actions/variables", "list variables", None),
                             ("POST", "/actions/variables/V", "set a variable", {"value": "x"})):
        r = api(m, f"/repos/demo/qms-confirm{p}", user="qms-bot", ok=False, json=body)
        rep(None, f"bot: {what}", r.status_code)
    rep(None, "bot: git ls-remote", sh("git", "ls-remote", url("qms-bot"), check=False).returncode)
    b = work / "b"; b.mkdir(); sh("git", "init", "-q", "-b", "evil", b); (b / ".forgejo/workflows").mkdir(parents=True)
    (b / ".forgejo/workflows/evil.yml").write_text(wf.read_text().replace("runs.txt", "evil.txt"))
    sh("git", "-c", "user.name=b", "-c", "user.email=b@x", "add", "-A", cwd=b); sh("git", "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-qm", "evil", cwd=b)
    rep(None, "bot: git push a branch", sh("git", "push", url("qms-bot"), "evil", cwd=b, check=False).returncode)
    r = api("POST", "/repos/demo/qms-confirm/actions/workflows/confirm.yml/dispatches", user="qms-bot", ok=False, json={"ref": "main", "inputs": {"x": "y"}})
    rep(None, "bot: dispatch with inputs", r.status_code)
    # logs through the web UI as the bot
    s = requests.Session(); 
    r = s.get(f"{base}/demo/qms-confirm/actions", auth=("qms-bot", PW)); rep(None, "bot: web actions page", r.status_code)
    r = s.get(f"{base}/demo/qms-confirm/actions/runs/1/jobs/0/logs", auth=("qms-bot", PW)); rep(None, "bot: web log download", f"{r.status_code} secret in plain text: {SECRET in r.text}; masked: {'***' in r.text}")
    r = s.get(f"{base}/demo/qms-confirm/settings/actions/secrets", auth=("qms-bot", PW)); rep(None, "bot: web secrets settings page", r.status_code)
finally:
    for p in procs: p.terminate()
