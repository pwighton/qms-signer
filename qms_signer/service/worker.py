"""The worker: webhook jobs, the sweep of open pull requests, the checks
of the controlled branch and of the signature tags (design plan, Steps 1
and 8), and housekeeping: the audit log's anchor, the check of Forgejo's
settings and the backups, each when its settings say it is due.

Webhooks are only hints that make a check happen sooner.  The sweep checks
every open pull request on a timer (2 minutes by default), so a lost
webhook delays a status but never loses one.  One worker process does all
of this in turn, so two checks never post the same update twice.
"""

import logging
import os
import signal
import time

from ..core.errors import QmsError, ToolError
from . import anchor, audit, backup, db, fillcommit, forgejo_audit
from . import keyconfirm
from .forgejo import Forgejo
from .mirror import Mirror
from .notify import Notifier, alert
from .reconcile import (PullState, check_branch, check_tags, evaluate_pull,
                        report_pull)

log = logging.getLogger(__name__)
KEY_CHECK_S = 15  # between looks for a confirmation that is awaited


class Service:
    """What the web app and the worker share."""

    def __init__(self, cfg, remote_url=None):
        self.cfg = cfg
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        # The verifier checks SAML replies with xmlsec1 (core/samlreply.py)
        # and knows nothing of this configuration; tell it where it is.
        if cfg.auth.saml and cfg.auth.saml.xmlsec_binary:
            os.environ.setdefault("QMS_XMLSEC1", cfg.auth.saml.xmlsec_binary)
        self.forgejo = Forgejo(cfg.forgejo_internal, cfg.bot_token)
        remote_url = remote_url or (
            lambda rc: f"{cfg.forgejo_internal}/{rc.full_name}.git")
        self.mirrors = {
            full: Mirror(cfg.state_dir, rc, remote_url(rc), cfg.bot_user,
                         cfg.bot_token)
            for full, rc in cfg.repos.items()}
        self.notifier = Notifier(cfg.notify)

    def connect(self):
        return db.connect(self.cfg.db_path)


def is_fork(pr, full_name):
    head_repo = (pr.get("head") or {}).get("repo") or {}
    return head_repo.get("full_name") != full_name


def fork_problem(pr, full_name):
    """Why a pull request from a fork cannot be signed, and what to do."""
    fork = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    return ("This pull request's changes are on a branch of a fork "
            f"({fork}), so they cannot be signed.  Once everyone has "
            "signed, qms-signer writes the names into each document's "
            "Approvals table by adding a commit to the branch with the "
            f"changes, and it can only do that on a branch of {full_name}.  "
            "To sign these changes, close this pull request and make them on "
            "a new branch here: in Forgejo's editor, choose \"Create a new "
            "branch for this commit and start a pull request\".")


class Worker:
    def __init__(self, service):
        self.svc = service
        self.cfg = service.cfg
        self.conn = service.connect()
        self._stop = False

    # --- pull requests ------------------------------------------------------

    def _report(self, full, pr, mirror):
        number = pr["number"]
        head = mirror.pull_head(number)
        if head is None:
            log.warning("%s#%s: head not fetched", full, number)
            return None
        if is_fork(pr, full):
            state = PullState(full, number, head=head,
                              problems=[fork_problem(pr, full)])
        else:
            state = evaluate_pull(mirror, number, head)
            if fillcommit.files_to_fill(state):
                state = self._fill(full, pr, mirror, state)
        posted = report_pull(self.svc.forgejo, self.cfg.base_url, state,
                             self.cfg.bot_user)
        log.info("%s#%s %s: %s%s", full, number, state.head[:12],
                 state.description,
                 f" (posted {', '.join(posted)})" if posted else "")
        return state

    def _fill(self, full, pr, mirror, state):
        """Step 6: the fill commit, then the state of that commit.  Forgejo
        moves the pull request's head ref a moment after a push, so the new
        commit is checked directly rather than through the ref."""
        number = pr["number"]
        with mirror.lock():
            commit = fillcommit.fill(mirror, state, pr["head"]["ref"],
                                     self.cfg.signing.tagger)
        if commit is None:
            return state
        audit.append(self.conn, "table.filled", repo=full, pull=number,
                     commit=commit,
                     documents=[d.label for d in state.documents])
        log.info("%s#%s: filled the Approvals tables in %s", full, number,
                 commit[:12])
        return evaluate_pull(mirror, number, commit)

    def _wanted(self, pr, rc):
        return (pr.get("state") == "open"
                and (pr.get("base") or {}).get("ref") == rc.branch)

    def check_pull(self, full, number):
        mirror = self.svc.mirrors[full]
        pr = self.svc.forgejo.pull(full, number)
        if not self._wanted(pr, mirror.cfg):
            return None
        with mirror.lock():
            mirror.fetch_branch()
            mirror.fetch_pull(number)
            mirror.sync_tags()
        return self._report(full, pr, mirror)

    def sweep(self, full):
        mirror = self.svc.mirrors[full]
        with mirror.lock():
            mirror.fetch_branch()
            mirror.fetch_pulls()
            mirror.sync_tags()
        states = []
        for pr in self.svc.forgejo.open_pulls(full):
            if self._wanted(pr, mirror.cfg):
                states.append(self._report(full, pr, mirror))
        return states

    # --- the controlled branch and the tags ---------------------------------

    def _restore(self, mirror, missing):
        """Pushes tags missing from Forgejo again, from the mirror (Step 8,
        check 2).  Returns the ones restored."""
        refs = [f"{name}:{name}" for name in missing]
        try:
            mirror.repo.run("push", "--atomic", "--quiet", mirror.remote_url,
                            *refs)
        except ToolError as e:
            log.error("%s: could not push missing tags again: %s",
                      mirror.cfg.full_name, e)
            return []
        return list(missing)

    def check_branch(self, full):
        mirror = self.svc.mirrors[full]
        with mirror.lock():
            mirror.fetch_branch()
            report, tag_problems = check_tags(mirror)
            restored = self._restore(mirror, report.missing) \
                if report.missing else []
        tag_problems = [p + (" (pushed again from the service's copy)"
                             if any(p.startswith(n.removeprefix("refs/tags/"))
                                    for n in restored) else "")
                        for p in tag_problems]
        commit, problems = check_branch(mirror)
        notify = self.cfg.notify
        if alert(self.conn, self.svc.notifier, full, "branch", problems,
                 notify.qa, context=f"Branch {mirror.cfg.branch} at "
                 f"{commit}.") == "problems":
            for p in problems:
                event = ("anomaly.table_mismatch" if "Approvals row" in p
                         else "anomaly.unsigned_on_main")
                audit.append(self.conn, event, repo=full, commit=commit,
                             problem=p)
        if alert(self.conn, self.svc.notifier, full, "tags", tag_problems,
                 notify.qa + notify.security) == "problems":
            for p in tag_problems:
                event = ("anomaly.tag_missing" if "missing" in p
                         else "anomaly.tag_changed")
                audit.append(self.conn, event, repo=full, problem=p)
        log.info("%s %s at %s: %s", full, mirror.cfg.branch,
                 (commit or "?")[:12],
                 f"{len(problems) + len(tag_problems)} problems"
                 if problems or tag_problems else "ok")
        return problems, tag_problems

    # --- the loop -----------------------------------------------------------

    def _guarded(self, what, fn, *args):
        """Runs one check; a failure is logged and the loop carries on, so
        Forgejo being away for a moment delays a check but stops nothing."""
        try:
            return fn(*args)
        except QmsError as e:
            log.error("%s failed: %s", what, e)
        except Exception:
            log.exception("%s failed", what)
        return None

    def run_jobs(self):
        for full, job, number in db.take_jobs(self.conn):
            if full not in self.svc.mirrors:
                continue
            if job == "pull":
                self._guarded(f"{full}#{number}", self.check_pull, full,
                              number)
            elif job == "branch":
                self._guarded(f"{full} branch", self.check_branch, full)
                self._guarded(f"{full} sweep", self.sweep, full)

    def run_once(self):
        self.key_requests()
        for full in self.svc.mirrors:
            self._guarded(f"{full} sweep", self.sweep, full)
            self._guarded(f"{full} branch", self.check_branch, full)
        self.housekeeping()

    def housekeeping(self):
        """The scheduled jobs, each run only when due."""
        self._guarded("anchor", anchor.run_if_due, self.svc, self.conn)
        self._guarded("forgejo audit", forgejo_audit.run_if_due, self.svc,
                      self.conn)
        self._guarded("backup", backup.run_if_due, self.svc, self.conn)

    def key_requests(self):
        """Login-system keys waiting for the confirmer (keyconfirm.py)."""
        return self._guarded("login keys", keyconfirm.sweep, self.svc,
                             self.conn)

    def stop(self, *_):
        self._stop = True

    def run(self):
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        next_sweep = next_branch = next_keys = 0.0
        log.info("worker started: sweep every %s s, branch check every %s s",
                 self.cfg.pr_sweep_s, self.cfg.main_check_s)
        if not self.svc.mirrors:
            log.info("no repositories configured yet: enrolment only")
        while not self._stop:
            self.run_jobs()
            now = time.monotonic()
            if now >= next_branch:
                for full in self.svc.mirrors:
                    self._guarded(f"{full} branch", self.check_branch, full)
                db.delete_expired_sessions(self.conn)
                self.housekeeping()
                next_branch = now + self.cfg.main_check_s
            # While a login-system key is waiting for the confirmer, look
            # for its confirmation often, and check the pull requests as
            # soon as it is there.
            waiting = keyconfirm.pending(self.conn)
            if waiting and now >= next_keys and now < next_sweep:
                left = self.key_requests()
                next_keys = now + KEY_CHECK_S
                if left is not None and left < waiting:
                    next_sweep = 0.0
            if now >= next_sweep:
                self.key_requests()
                for full in self.svc.mirrors:
                    self._guarded(f"{full} sweep", self.sweep, full)
                next_sweep = now + self.cfg.pr_sweep_s
            time.sleep(1)
        log.info("worker stopped")
