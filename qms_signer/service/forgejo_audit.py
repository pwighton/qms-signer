"""The check of Forgejo's settings against the design plan's *Forgejo
configuration checklist* (WI-003).

It reads, through Forgejo's API, the settings of every repository the
service looks after, the organization's owners, and Forgejo's clock, and
names any other repository in the organization that holds `.qms/` files.
What the API does not show is listed to be checked by hand.

It needs a read-only token of an account that administers those
repositories (Forgejo shows protections and webhooks only to repository
admins).  The worker runs it every `[forgejo_audit] interval_days` when it
has that token, emails the report to QA, and records the run in the audit
log; `qms-signer forgejo-audit` runs it by hand.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import audit
from .forgejo import Forgejo, ForgejoError

log = logging.getLogger(__name__)

OK, PROBLEM, BY_HAND, INFO = "OK", "PROBLEM", "CHECK BY HAND", "INFO"
PROTECTED_TAGS = ("sig/*", "ts/*", "ev/*", "audit/*")
HOOK_EVENTS = {"push", "pull_request", "pull_request_sync"}
MAX_CLOCK_S = 60


@dataclass
class Report:
    when: datetime
    version: str = ""
    sections: dict = field(default_factory=dict)  # title -> [(status, text)]

    def add(self, section, status, text):
        self.sections.setdefault(section, []).append((status, text))

    def count(self, status):
        return sum(s == status for items in self.sections.values()
                   for s, _ in items)

    @property
    def ok(self):
        return self.count(PROBLEM) == 0

    def text(self):
        lines = [f"qms-signer forgejo-audit, "
                 f"{self.when.strftime('%Y-%m-%d %H:%M:%S')} UTC, against "
                 f"Forgejo {self.version}",
                 f"{self.count(PROBLEM)} problems, {self.count(BY_HAND)} "
                 "items to check by hand", ""]
        for title, items in self.sections.items():
            lines.append(f"== {title} ==")
            lines += [f"{status:<14} {text}" for status, text in items]
            lines.append("")
        return "\n".join(lines)


def _get(api, path, report, section, what):
    try:
        return api.api("GET", path)
    except ForgejoError as e:
        report.add(section, PROBLEM, f"{what}: cannot be read ({e}); the "
                   "audit account must administer this repository")
        return None


def _repository(api, cfg, rc, report):
    full, section = rc.full_name, rc.full_name
    repo = _get(api, f"/repos/{full}", report, section, "the repository")
    if repo is None:
        return
    owner = repo["owner"]["login"]
    is_org = api.api("GET", f"/orgs/{owner}", allow=(404,)) is not None
    kind = "the organization" if is_org else "the user"
    mirror = "a mirror" if repo.get("mirror") else "not a mirror"
    report.add(section, OK if is_org and not repo.get("mirror") else PROBLEM,
               f"1. owned by {kind} {owner}; {mirror}")

    perm = api.api("GET", f"/repos/{full}/collaborators/{cfg.bot_user}/"
                   "permission", allow=(403, 404))
    level = (perm or {}).get("permission", "none")
    report.add(section, OK if level == "write" else PROBLEM,
               f"2. {cfg.bot_user} has {level} access (it needs write, and "
               "no more)")

    tags = _get(api, f"/repos/{full}/tag_protections", report, section,
                "protected tags")
    for pattern in PROTECTED_TAGS if tags is not None else ():
        rule = next((t for t in tags if t.get("name_pattern") == pattern),
                    None)
        if rule is None:
            report.add(section, PROBLEM, f"3. tags {pattern} are not "
                       "protected")
            continue
        users = rule.get("whitelist_usernames") or []
        teams = rule.get("whitelist_teams") or []
        good = users == [cfg.bot_user] and not teams
        who = ", ".join(users + teams) or "nobody"
        report.add(section, OK if good else PROBLEM,
                   f"3. tags {pattern}: only {who} may create them")

    rules = _get(api, f"/repos/{full}/branch_protections", report, section,
                 "branch protection")
    rule = next((r for r in rules or [] if (r.get("rule_name")
                                            or r.get("branch_name"))
                 == rc.branch), None)
    if rules is not None and rule is None:
        report.add(section, PROBLEM, f"4. {rc.branch} is not protected")
    elif rule is not None:
        wrong = []
        if rule.get("enable_push"):
            wrong.append("pushes are allowed")
        if not rule.get("enable_status_check") or "qms/signatures" not in (
                rule.get("status_check_contexts") or []):
            wrong.append("the qms/signatures status is not required")
        if not rule.get("block_on_outdated_branch"):
            wrong.append("out-of-date branches are not blocked")
        if not rule.get("apply_to_admins"):
            wrong.append("administrators are exempt")
        report.add(section, PROBLEM if wrong else OK,
                   f"4. {rc.branch}: " + ("; ".join(wrong) if wrong else
                                          "no pushes, qms/signatures "
                                          "required, up to date, applies "
                                          "to administrators"))
        if rule.get("enable_merge_whitelist"):
            who = (rule.get("merge_whitelist_teams") or []) + (
                rule.get("merge_whitelist_usernames") or [])
            report.add(section, INFO, f"4. only {', '.join(who)} may merge")

    hooks = _get(api, f"/repos/{full}/hooks", report, section, "webhooks")
    hook = next((h for h in hooks or []
                 if h.get("config", {}).get("url", "").rstrip("/").endswith(
                     "/hooks/forgejo")), None)
    if hooks is not None and hook is None:
        report.add(section, PROBLEM, "5. no webhook to qms-signer")
    elif hook is not None:
        wrong = []
        if not hook.get("active"):
            wrong.append("not active")
        if hook.get("type") != "forgejo":
            wrong.append(f"type {hook.get('type')}")
        if hook.get("config", {}).get("content_type") != "json":
            wrong.append("not JSON")
        missing = HOOK_EVENTS - set(hook.get("events") or [])
        if missing:
            wrong.append("events missing: " + ", ".join(sorted(missing)))
        report.add(section, PROBLEM if wrong else OK,
                   f"5. webhook to {hook['config']['url']}: "
                   + ("; ".join(wrong) if wrong else "active, JSON, the "
                      "right events (its secret cannot be read)"))

    for key, want, label in (
            ("allow_rebase", False, "Rebase then fast-forward"),
            ("allow_fast_forward_only_merge", False, "Fast-forward only"),
            ("default_delete_branch_after_merge", True,
             "Delete pull request branch after merge by default")):
        good = bool(repo.get(key)) == want
        report.add(section, OK if good else PROBLEM,
                   f"10. {label}: {'on' if repo.get(key) else 'off'}")


def _organization(api, orgs, report):
    section = "Organization and server"
    for org in sorted(orgs):
        try:
            teams = api.pages(f"/orgs/{org}/teams")
            owners = next((t for t in teams
                           if t.get("permission") == "owner"), None)
            names = [m["login"] for m in api.pages(
                f"/teams/{owners['id']}/members")] if owners else []
        except ForgejoError:
            report.add(section, BY_HAND, f"9. owners of {org} (Forgejo shows "
                       "them only to members of the Owners team)")
            continue
        report.add(section, INFO, f"9. owners of {org}: "
                   f"{', '.join(names) or 'none visible'}")
    me = api.api("GET", "/user")
    if me.get("is_admin"):
        admins = [u["login"] for u in api.pages("/admin/users")
                  if u.get("is_admin")]
        report.add(section, INFO, f"9. site admins: {', '.join(admins)}")
    else:
        report.add(section, BY_HAND, "9. site admins (only a site admin's "
                   "token can list them)")
    offset = api.clock_offset()
    report.add(section, OK if abs(offset) <= MAX_CLOCK_S else PROBLEM,
               f"8. Forgejo's clock and this server's differ by "
               f"{abs(offset):.0f} s")


def _other_repositories(api, cfg, orgs, report):
    section = "Other repositories in the organization"
    for org in sorted(orgs):
        for repo in api.pages(f"/orgs/{org}/repos"):
            full = repo["full_name"]
            if full in cfg.repos:
                continue
            qms = api.api("GET", f"/repos/{full}/contents/.qms",
                          allow=(404,))
            if qms is not None:
                report.add(section, PROBLEM, f"{full} has .qms/ files, but "
                           "qms-signer does not look after it")
                continue
            perm = api.api("GET", f"/repos/{full}/collaborators/"
                           f"{cfg.bot_user}/permission", allow=(403, 404))
            if (perm or {}).get("permission") in ("write", "admin", "owner"):
                report.add(section, PROBLEM, f"{full}: {cfg.bot_user} can "
                           "write to it, but qms-signer does not look after "
                           "it")
            else:
                report.add(section, INFO, f"{full}: no .qms/ files")
    if section not in report.sections:
        report.add(section, INFO, "none visible")


def run(cfg, api, now=None):
    """Checks every repository in the configuration; returns a Report."""
    report = Report(now or datetime.now(timezone.utc))
    report.version = (api.api("GET", "/version") or {}).get("version", "?")
    orgs = set()
    if not cfg.repos:
        report.add("Repositories", INFO, "none configured yet (enrolment "
                   "only)")
    for rc in cfg.repos.values():
        orgs.add(rc.full_name.split("/")[0])
        _repository(api, cfg, rc, report)
    _organization(api, orgs, report)
    _other_repositories(api, cfg, orgs, report)
    section = "Check by hand"
    forgejo_on = "forgejo" in cfg.auth.enabled
    basic = "on" if forgejo_on else "off"
    method = "switched on" if forgejo_on else "off"
    for text in (
            "2. the bot's token has only the scopes write:repository and "
            "write:issue",
            "5. [webhook] ALLOWED_HOST_LIST includes qms-signer's host",
            "6. [oauth2] ENABLED, and qms-signer's OAuth2 application has "
            "exactly its redirect URI",
            f"7. ENABLE_BASIC_AUTHENTICATION is {basic} (the Forgejo "
            f"password method is {method})",
            "8. NTP on every host",
            "10. [repository] DISABLE_FORKS, if this Forgejo serves only "
            "the QMS"):
        report.add(section, BY_HAND, text)
    return report


# --- the weekly run ---------------------------------------------------------

def due(conn, settings, now):
    if settings.interval_days == 0 or not settings.token:
        return False
    row = conn.execute("SELECT time FROM audit WHERE event = 'forgejo.audit' "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    if row is None:
        return True
    last = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
    return (now - last).total_seconds() >= settings.interval_days * 86400


def run_and_report(svc, conn, api=None):
    """Runs the check, records it, and emails the report to QA."""
    cfg = svc.cfg
    api = api or Forgejo(cfg.forgejo_internal, cfg.forgejo_audit.token)
    report = run(cfg, api)
    audit.append(conn, "forgejo.audit", problems=report.count(PROBLEM),
                 by_hand=report.count(BY_HAND))
    subject = ("qms-signer: Forgejo settings check: "
               + ("all OK" if report.ok else
                  f"{report.count(PROBLEM)} problems found"))
    try:
        svc.notifier.send(cfg.notify.qa, subject, report.text())
    except OSError as e:
        log.error("Forgejo settings report not sent: %s", e)
    return report


def run_if_due(svc, conn):
    # With no repositories yet there is nothing to check on a schedule;
    # `qms-signer forgejo-audit` still runs by hand.
    if not svc.cfg.repos or not due(conn, svc.cfg.forgejo_audit,
                                    datetime.now(timezone.utc)):
        return None
    try:
        return run_and_report(svc, conn)
    except ForgejoError as e:
        # Recorded as a run, so it is tried again after the interval.
        log.error("Forgejo settings check failed: %s", e)
        audit.append(conn, "forgejo.audit", failed=str(e)[:300])
        try:
            svc.notifier.send(svc.cfg.notify.qa, "qms-signer: Forgejo "
                              "settings check could not run",
                              f"The check could not read Forgejo: {e}\n\n"
                              "It tries again after [forgejo_audit] "
                              "interval_days; `qms-signer forgejo-audit` "
                              "runs it by hand.")
        except OSError as mail_error:
            log.error("email not sent: %s", mail_error)
        return None
