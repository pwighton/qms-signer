"""Backups of the service's own state (WI-003): what is on its server and
not in git.

Each backup is a dated folder holding a consistent copy of the database
(the audit log, intents, failed logins, lockouts), the evidence store, a
git bundle of each mirror (the copy the worker pushes deleted signature
tags back from), the configuration file, and a list of SHA-256s.  The
signing key and the other secret files are left out: they are kept under
key custody, not copied into routine backups.

The worker makes one every `[backup] interval_days` and keeps the newest
`keep`; `qms-signer backup FOLDER` makes one by hand.  Getting the folder
off the server is the institution's job.

To restore: stop the service, copy `qms-signer.db` and `evidence/` into
the state folder, clone each bundle with `git clone --mirror` to
`<state>/mirror/<owner>/<name>.git`, put back the configuration and the
secret files, and start the service; `qms-signer audit-verify` then checks
the log against its anchors.
"""

import hashlib
import logging
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from ..core.errors import ToolError
from . import audit

log = logging.getLogger(__name__)

PREFIX = "qms-signer-"


def _manifest(dest):
    lines = []
    for path in sorted(p for p in dest.rglob("*") if p.is_file()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(dest).as_posix()}")
    (dest / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")
    return len(lines)


def make(svc, conn, folder=None, now=None):
    """Makes one backup; returns its folder."""
    cfg = svc.cfg
    now = now or datetime.now(timezone.utc)
    folder = Path(folder or cfg.backup_folder)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = folder / f"{PREFIX}{now.strftime('%Y%m%d-%H%M%S')}"
    dest.mkdir(mode=0o700)
    src = sqlite3.connect(str(cfg.db_path))
    try:
        dst = sqlite3.connect(str(dest / "qms-signer.db"))
        with dst:
            src.backup(dst)
        dst.close()
    finally:
        src.close()
    evidence = cfg.state_dir / "evidence"
    if evidence.exists():
        shutil.copytree(evidence, dest / "evidence")
    (dest / "mirror").mkdir()
    for full, mirror in svc.mirrors.items():
        if not (mirror.path / "HEAD").exists():
            continue
        bundle = dest / "mirror" / f"{full.replace('/', '__')}.bundle"
        with mirror.lock():
            try:
                mirror.repo.run("bundle", "create", "--quiet", str(bundle),
                                "--all")
            except ToolError as e:
                log.error("%s: mirror not bundled: %s", full, e)
    if cfg.source and cfg.source.exists():
        shutil.copy2(cfg.source, dest / cfg.source.name)
    files = _manifest(dest)
    audit.append(conn, "backup", folder=str(dest), files=files)
    _prune(folder, cfg.backup.keep)
    return dest


def _prune(folder, keep):
    backups = sorted(p for p in folder.iterdir()
                     if p.is_dir() and p.name.startswith(PREFIX))
    for old in backups[:-keep] if keep else []:
        shutil.rmtree(old)


def due(conn, settings, now):
    """Whether a backup is due: `interval_days` after the last attempt,
    successful or not, so a failure is retried (and reported) once per
    interval, not at every check."""
    if settings.interval_days == 0:
        return False
    row = conn.execute("SELECT time FROM audit WHERE event = 'backup' "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    if row is None:
        return True
    last = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
    return (now - last).total_seconds() >= settings.interval_days * 86400


def run_if_due(svc, conn):
    if not due(conn, svc.cfg.backup, datetime.now(timezone.utc)):
        return None
    try:
        return make(svc, conn)
    except (OSError, sqlite3.Error) as e:
        log.error("backup failed: %s", e)
        audit.append(conn, "backup", failed=str(e)[:300])
        try:
            svc.notifier.send(svc.cfg.notify.qa, "qms-signer: backup failed",
                              f"qms-signer could not make its backup: {e}\n\n"
                              "It tries again after [backup] interval_days; "
                              "`qms-signer backup` makes one by hand.")
        except OSError as mail_error:
            log.error("backup failure email not sent: %s", mail_error)
        return None
