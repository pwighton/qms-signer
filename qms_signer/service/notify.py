"""Email alerts to QA and to security (design plan, Step 8).

An alert is sent when a check's list of problems changes: once when
problems appear or change, and once when they are all fixed.  A check that
keeps finding the same problems does not send the same email again.
"""

import hashlib
import json
import logging
import smtplib
from email.message import EmailMessage

from . import db

log = logging.getLogger(__name__)


class Notifier:
    def __init__(self, notify_cfg):
        self.cfg = notify_cfg

    def send(self, to, subject, body):
        if not to:
            return False
        if not self.cfg.smtp_host:
            log.warning("no SMTP server configured; not sent: %s", subject)
            return False
        msg = EmailMessage()
        msg["From"] = self.cfg.sender
        msg["To"] = ", ".join(to)
        msg["Subject"] = subject
        msg.set_content(body)
        with smtplib.SMTP(self.cfg.smtp_host, self.cfg.smtp_port,
                          timeout=30) as smtp:
            smtp.send_message(msg)
        return True


def problems_fingerprint(problems):
    data = json.dumps(sorted(problems)).encode()
    return hashlib.sha256(data).hexdigest()[:16]


CHECKS = {
    "branch": "the check of the controlled branch",
    "tags": "the check that signature tags still exist",
}


def alert(conn, notifier, repo, check_name, problems, to, context=""):
    """Sends an alert if this check's problems changed since the last one
    sent.  Returns "problems", "fixed" or None."""
    fp = problems_fingerprint(problems)
    last_fp, last_problems = db.last_alert(conn, repo, check_name)
    if fp == last_fp or (last_fp is None and not problems):
        if last_fp is None:
            db.record_alert(conn, repo, check_name, fp, problems)
        return None
    what = CHECKS.get(check_name, check_name)
    if problems:
        subject = f"qms-signer: problems found in {repo}"
        body = [f"qms-signer found problems in {repo}, during {what}.",
                context, "", *[f"- {p}" for p in problems], "",
                "Nothing has been changed.  Investigate, and revert content "
                "that was not approved."]
        outcome = "problems"
    else:
        subject = f"qms-signer: problems fixed in {repo}"
        body = [f"The problems qms-signer reported in {repo}, during {what}, "
                "are no longer found:", "",
                *[f"- {p}" for p in last_problems]]
        outcome = "fixed"
    notifier.send(to, subject, "\n".join(x for x in body if x is not None))
    db.record_alert(conn, repo, check_name, fp, problems)
    return outcome
