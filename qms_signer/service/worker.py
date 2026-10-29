"""The worker: webhook jobs, the sweep of open pull requests, and the checks
of the controlled branch and of the signature tags (design plan, Steps 1
and 8).

Webhooks are only hints that make a check happen sooner.  The sweep checks
every open pull request on a timer (2 minutes by default), so a lost
webhook delays a status but never loses one.  One worker process does all
of this in turn, so two checks never post the same update twice.
"""

import logging
import signal
import time

from ..core.errors import QmsError
from . import db
from .forgejo import Forgejo
from .mirror import Mirror
from .notify import Notifier, alert
from .reconcile import (PullState, check_branch, check_tags, evaluate_pull,
                        report_pull)

log = logging.getLogger(__name__)


class Service:
    """What the web app and the worker share."""

    def __init__(self, cfg, remote_url=None):
        self.cfg = cfg
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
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
            state = PullState(full, number, head=head, problems=[
                "pull requests from forks cannot be signed: the service "
                "fills the tables on a branch of this repository"])
        else:
            state = evaluate_pull(mirror, number, head)
        posted = report_pull(self.svc.forgejo, self.cfg.base_url, state,
                             self.cfg.bot_user)
        log.info("%s#%s %s: %s%s", full, number, head[:12], state.description,
                 f" (posted {', '.join(posted)})" if posted else "")
        return state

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

    def check_branch(self, full):
        mirror = self.svc.mirrors[full]
        with mirror.lock():
            mirror.fetch_branch()
            _, tag_problems = check_tags(mirror)
        commit, problems = check_branch(mirror)
        notify = self.cfg.notify
        alert(self.conn, self.svc.notifier, full, "branch", problems,
              notify.qa, context=f"Branch {mirror.cfg.branch} at {commit}.")
        alert(self.conn, self.svc.notifier, full, "tags", tag_problems,
              notify.qa + notify.security)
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
        for full in self.svc.mirrors:
            self._guarded(f"{full} sweep", self.sweep, full)
            self._guarded(f"{full} branch", self.check_branch, full)

    def stop(self, *_):
        self._stop = True

    def run(self):
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        next_sweep = next_branch = 0.0
        log.info("worker started: sweep every %s s, branch check every %s s",
                 self.cfg.pr_sweep_s, self.cfg.main_check_s)
        while not self._stop:
            self.run_jobs()
            now = time.monotonic()
            if now >= next_branch:
                for full in self.svc.mirrors:
                    self._guarded(f"{full} branch", self.check_branch, full)
                db.delete_expired_sessions(self.conn)
                next_branch = now + self.cfg.main_check_s
            if now >= next_sweep:
                for full in self.svc.mirrors:
                    self._guarded(f"{full} sweep", self.sweep, full)
                next_sweep = now + self.cfg.pr_sweep_s
            time.sleep(1)
        log.info("worker stopped")
