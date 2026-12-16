"""The check of Forgejo's settings (forgejo_audit.py), against a stub of
Forgejo's API.  The end-to-end tests run it against the real Forgejo."""

import copy
from types import SimpleNamespace

from qms_signer.service import forgejo_audit as fa
from qms_signer.service.forgejo import ForgejoError

REPO = "inst/qms"
GOOD = {
    "/version": {"version": "16.0.6"},
    f"/repos/{REPO}": {"owner": {"login": "inst"}, "mirror": False,
                       "allow_rebase": False,
                       "allow_fast_forward_only_merge": False,
                       "default_delete_branch_after_merge": True},
    "/orgs/inst": {"username": "inst"},
    f"/repos/{REPO}/collaborators/qms-bot/permission": {
        "permission": "write"},
    f"/repos/{REPO}/tag_protections": [
        {"name_pattern": p, "whitelist_usernames": ["qms-bot"]}
        for p in ("sig/*", "ts/*", "ev/*", "audit/*")],
    f"/repos/{REPO}/branch_protections": [
        {"rule_name": "main", "enable_push": False,
         "enable_status_check": True,
         "status_check_contexts": ["qms/signatures"],
         "block_on_outdated_branch": True, "apply_to_admins": True,
         "enable_merge_whitelist": True, "merge_whitelist_teams": ["qa"]}],
    f"/repos/{REPO}/hooks": [
        {"type": "forgejo", "active": True,
         "config": {"url": "https://signer.example/hooks/forgejo",
                    "content_type": "json"},
         "events": ["push", "pull_request", "pull_request_sync"]}],
    "/user": {"login": "qms-auditor", "is_admin": False},
    "/orgs/inst/teams": [{"id": 1, "name": "Owners",
                          "permission": "owner"}],
    "/teams/1/members": [{"login": "director"}],
    "/orgs/inst/repos": [{"full_name": REPO},
                         {"full_name": "inst/website"}],
    "/repos/inst/website/collaborators/qms-bot/permission": {
        "permission": "read"},
}


class StubApi:
    def __init__(self, data, offset=1.0):
        self.data = data
        self.offset = offset

    def api(self, method, path, allow=(), **kw):
        if path not in self.data:
            if 404 in allow:
                return None
            raise ForgejoError(f"GET {path}: HTTP 404")
        value = self.data[path]
        if isinstance(value, Exception):
            raise value
        return value

    def pages(self, path, params=None):
        return self.api("GET", path)

    def clock_offset(self):
        return self.offset


CFG = SimpleNamespace(
    repos={REPO: SimpleNamespace(full_name=REPO, branch="main")},
    bot_user="qms-bot", auth=SimpleNamespace(enabled=["oidc"]),
    confirm=None)

# With the confirmer of login-system keys set up.
CONFIRM = "inst/qms-confirm"
CFG_CONFIRM = SimpleNamespace(**{**vars(CFG), "confirm": SimpleNamespace(
    repository=CONFIRM, account="qms-confirmer")})
GOOD_CONFIRM = copy.deepcopy(GOOD)
GOOD_CONFIRM[f"/repos/{REPO}"]["has_actions"] = False
GOOD_CONFIRM[f"/repos/{REPO}/tag_protections"].append(
    {"name_pattern": "loginkey/*", "whitelist_usernames": ["qms-confirmer"]})
GOOD_CONFIRM["/orgs/inst/repos"].append({"full_name": CONFIRM})
GOOD_CONFIRM[f"/repos/{CONFIRM}/collaborators"] = [{"login": "forge-admin"}]
# What the bot's own token shows of the confirmer's repository.
AS_BOT = {f"/repos/{CONFIRM}": {
    "permissions": {"admin": False, "push": False, "pull": False},
    "has_actions": True}}


def confirm_run(data=GOOD_CONFIRM, as_bot=AS_BOT):
    return fa.run(CFG_CONFIRM, StubApi(data), bot_api=StubApi(as_bot))


def test_the_confirmers_settings_check_out():
    report = confirm_run()
    assert report.ok, report.text()
    text = report.text()
    assert "11. Actions are off for this repository" in text
    assert "12. tags loginkey/*: only qms-confirmer may create them" in text
    assert ("13. qms-bot sees this repository, to start its workflow, but "
            "cannot read its files, push to it or administer it") in text
    # The confirmer's repository is not "another repository the bot can
    # write to".
    assert CONFIRM not in text.split("== Other repositories")[1]


def test_loosened_confirmer_settings_are_problems():
    data = copy.deepcopy(GOOD_CONFIRM)
    data[f"/repos/{REPO}"]["has_actions"] = True
    data[f"/repos/{REPO}/tag_protections"][-1]["whitelist_usernames"] = [
        "qms-confirmer", "qms-bot"]
    data[f"/repos/{CONFIRM}/collaborators"].append({"login": "qms-bot"})
    as_bot = {f"/repos/{CONFIRM}": {
        "permissions": {"admin": False, "push": True, "pull": True},
        "has_actions": True}}
    assert problems(confirm_run(data, as_bot)) == [
        "11. Actions are on for this repository (a workflow here could be "
        "started by the bot's own tags)",
        "12. tags loginkey/*: only qms-confirmer, qms-bot may create them",
        "13. qms-bot is a collaborator; qms-bot can read its files, push "
        "to it"]
    del data[f"/repos/{REPO}/tag_protections"][-1]
    found = problems(confirm_run(data, {}))
    assert "12. tags loginkey/* are not protected" in found
    assert any("cannot see this repository" in t for t in found)


def problems(report):
    return [t for items in report.sections.values() for s, t in items
            if s == fa.PROBLEM]


def test_a_well_set_up_forgejo_has_no_problems():
    report = fa.run(CFG, StubApi(GOOD))
    assert problems(report) == []
    text = report.text()
    assert "against Forgejo 16.0.6" in text
    assert "9. owners of inst: director" in text
    assert "CHECK BY HAND  9. site admins" in text
    assert "inst/website: no .qms/ files" in text
    assert "7. ENABLE_BASIC_AUTHENTICATION is off" in text


def test_loosened_settings_are_problems():
    data = copy.deepcopy(GOOD)
    data[f"/repos/{REPO}"]["allow_rebase"] = True
    data[f"/repos/{REPO}/tag_protections"].pop()  # audit/* unprotected
    rule = data[f"/repos/{REPO}/branch_protections"][0]
    rule.update(enable_push=True, apply_to_admins=False)
    data[f"/repos/{REPO}/hooks"][0]["events"] = ["push"]
    data[f"/repos/{REPO}/collaborators/qms-bot/permission"] = {
        "permission": "admin"}
    found = problems(fa.run(CFG, StubApi(data, offset=-95)))
    assert found == [
        "2. qms-bot has admin access (it needs write, and no more)",
        "3. tags audit/* are not protected",
        "4. main: pushes are allowed; administrators are exempt",
        "5. webhook to https://signer.example/hooks/forgejo: events "
        "missing: pull_request, pull_request_sync",
        "10. Rebase then fast-forward: on",
        "8. Forgejo's clock and this server's differ by 95 s"]


def test_other_repositories_with_qms_files_or_bot_access_are_named():
    data = copy.deepcopy(GOOD)
    data["/orgs/inst/repos"].append({"full_name": "inst/study-1"})
    data["/repos/inst/study-1/contents/.qms"] = [{"name": "policy.yaml"}]
    data["/repos/inst/website/collaborators/qms-bot/permission"] = {
        "permission": "write"}
    assert problems(fa.run(CFG, StubApi(data))) == [
        "inst/website: qms-bot can write to it, but qms-signer does not "
        "look after it",
        "inst/study-1 has .qms/ files, but qms-signer does not look after "
        "it"]


def test_settings_the_account_cannot_read_are_problems():
    data = copy.deepcopy(GOOD)
    data[f"/repos/{REPO}/branch_protections"] = ForgejoError("HTTP 403")
    assert problems(fa.run(CFG, StubApi(data))) == [
        "branch protection: cannot be read (HTTP 403); the audit account "
        "must administer this repository"]


def test_a_site_admin_token_lists_the_site_admins():
    data = copy.deepcopy(GOOD)
    data["/user"]["is_admin"] = True
    data["/admin/users"] = [{"login": "root", "is_admin": True},
                            {"login": "alice", "is_admin": False}]
    assert "9. site admins: root" in fa.run(CFG, StubApi(data)).text()


def test_the_weekly_run_records_and_emails_the_report(tmp_path):
    from datetime import datetime, timedelta, timezone
    from qms_signer.service import audit, db
    from qms_signer.service.config import ForgejoAudit
    conn = db.connect(tmp_path / "db")
    weekly = ForgejoAudit(interval_days=7, token="t")
    now = datetime.now(timezone.utc)
    assert fa.due(conn, weekly, now)
    assert not fa.due(conn, ForgejoAudit(interval_days=7), now)  # no token
    assert not fa.due(conn, ForgejoAudit(interval_days=0, token="t"), now)
    sent = []
    svc = SimpleNamespace(
        cfg=SimpleNamespace(**vars(CFG), notify=SimpleNamespace(
            qa=["qa@example.org"])),
        notifier=SimpleNamespace(send=lambda *a: sent.append(a)))
    fa.run_and_report(svc, conn, StubApi(GOOD))
    assert sent[0][:2] == (["qa@example.org"],
                           "qms-signer: Forgejo settings check: all OK")
    entry = list(audit.entries(conn))[-1]
    assert (entry["event"], entry["data"]["problems"]) == ("forgejo.audit", 0)
    assert not fa.due(conn, weekly, now + timedelta(days=6))
    assert fa.due(conn, weekly, now + timedelta(days=7, minutes=1))


def test_with_no_repositories_yet_it_runs_only_by_hand(tmp_path):
    from qms_signer.service import db
    from qms_signer.service.config import ForgejoAudit
    cfg = SimpleNamespace(**{**vars(CFG), "repos": {}},
                          forgejo_audit=ForgejoAudit(7, token="t"))
    text = fa.run(cfg, StubApi(GOOD)).text()
    assert "none configured yet (enrolment only)" in text
    svc = SimpleNamespace(cfg=cfg)
    assert fa.run_if_due(svc, db.connect(tmp_path / "db")) is None


def test_owners_hidden_from_the_account_are_checked_by_hand():
    data = copy.deepcopy(GOOD)
    data["/teams/1/members"] = ForgejoError("HTTP 403 Must be a team member")
    text = fa.run(CFG, StubApi(data)).text()
    assert "CHECK BY HAND  9. owners of inst (Forgejo shows them only" in text


def test_a_check_that_cannot_reach_forgejo_is_reported_once(tmp_path):
    from qms_signer.service import db
    from qms_signer.service.config import ForgejoAudit
    conn = db.connect(tmp_path / "db")
    sent = []
    cfg = SimpleNamespace(**vars(CFG), notify=SimpleNamespace(qa=["qa@x"]),
                          forgejo_audit=ForgejoAudit(7, token="t"),
                          forgejo_internal="http://127.0.0.1:9")
    svc = SimpleNamespace(cfg=cfg,
                          notifier=SimpleNamespace(send=lambda *a:
                                                   sent.append(a)))
    assert fa.run_if_due(svc, conn) is None
    assert sent[0][1] == ("qms-signer: Forgejo settings check could not "
                          "run")
    assert fa.run_if_due(svc, conn) is None  # not again until next week
    assert len(sent) == 1
