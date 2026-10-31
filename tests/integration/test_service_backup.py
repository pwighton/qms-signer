"""Backups of the service's own state (backup.py): what goes in, what stays
out, that a backup restores, and the schedule."""

import shutil
import subprocess
from datetime import datetime, timedelta, timezone

from qms_signer.service import audit, backup, db, evidence
from qms_signer.service.config import Backup

from tests.integration.test_service_signing import sign, site  # noqa: F401


def test_a_backup_restores_into_an_empty_state_folder(site, tmp_path):
    h = site
    sign(h, "bob", ["SOP-002|Approver"])
    digest = evidence.save(h.cfg.state_dir, "oidc", "eyJ.token.sig",
                           jwks={"keys": []})
    conn = h.svc.connect()
    dest = backup.make(h.svc, conn, tmp_path / "backups")
    names = {p.relative_to(dest).as_posix() for p in dest.rglob("*")
             if p.is_file()}
    assert {"qms-signer.db", "MANIFEST.sha256",
            f"evidence/oidc/{digest}.json",
            "mirror/demo-institute__obs-qms.bundle"} <= names
    # The signing key and the secrets stay out.
    assert not any("key" in n or "secret" in n for n in names)
    assert oct(dest.stat().st_mode & 0o777) == "0o700"

    # Restore: the database, the evidence and the mirror.
    state = tmp_path / "restored"
    state.mkdir()
    shutil.copy(dest / "qms-signer.db", state / "qms-signer.db")
    shutil.copytree(dest / "evidence", state / "evidence")
    mirror = state / "mirror/demo-institute/obs-qms.git"
    subprocess.run(["git", "clone", "-q", "--mirror",
                    str(dest / "mirror/demo-institute__obs-qms.bundle"),
                    str(mirror)], check=True)
    restored = db.connect(state / "qms-signer.db")
    problems, count, _ = audit.verify(restored)
    assert problems == [] and count == len(list(audit.entries(conn))) - 1
    assert evidence.load(state, "oidc", digest)["reply"] == "eyJ.token.sig"
    tags = subprocess.run(["git", "--git-dir", str(mirror), "tag", "-l",
                           "sig/*"], capture_output=True, text=True,
                          check=True).stdout.split()
    assert tags == h.remote_git("tag", "-l", "sig/*").split()


def test_old_backups_are_pruned_and_the_run_is_scheduled(site, tmp_path):
    h = site
    h.cfg.backup = Backup(interval_days=1, folder=tmp_path / "b", keep=2)
    conn = h.svc.connect()
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    for day in range(3):
        backup.make(h.svc, conn, now=start + timedelta(days=day))
    kept = sorted(p.name for p in (tmp_path / "b").iterdir())
    assert kept == ["qms-signer-20261102-000000", "qms-signer-20261103-000000"]
    now = datetime.now(timezone.utc)
    assert not backup.due(conn, h.cfg.backup, now)
    assert backup.due(conn, h.cfg.backup, now + timedelta(days=1, minutes=1))
    assert not backup.due(conn, Backup(interval_days=0), now + timedelta(9))


def test_a_failed_backup_is_reported_to_qa(site, tmp_path):
    h = site
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("")
    h.cfg.backup = Backup(interval_days=1, folder=blocker)
    conn = h.svc.connect()
    assert backup.run_if_due(h.svc, conn) is None
    to, subject, body = h.sent[-1]
    assert subject == "qms-signer: backup failed"
    # Not again at the next check: after the interval.
    sent = len(h.sent)
    assert backup.run_if_due(h.svc, conn) is None
    assert len(h.sent) == sent
