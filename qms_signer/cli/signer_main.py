"""qms-signer: the signing service.

    qms-signer serve [--bind ADDR] [--workers N]   the web app (gunicorn)
    qms-signer worker [--once]                     sweeps and checks
    qms-signer check-config                        read and check the config
    qms-signer audit-verify                        check the audit log chain
    qms-signer anchor                              anchor the audit log now
    qms-signer forgejo-audit [--token-file F]      check Forgejo's settings
    qms-signer backup [FOLDER]                     back up the service's state
    qms-signer audit-report --doc|--pr|... -o DIR  the audit pack
    qms-signer export FOLDER [--image FILE]        an archive of the QMS
    qms-signer unlock USERNAME                     end a signing lockout

The configuration file is --config FILE, or the file named by
QMS_SIGNER_CONFIG, or /etc/qms-signer/config.toml.

Exit status: 0 on success, 1 when a check fails, 2 for usage or
configuration errors.
"""

import argparse
import logging
import os
import shutil
import sys
from pathlib import Path

from ..core.errors import QmsError
from ..service import config as config_mod

DEFAULT_CONFIG = "/etc/qms-signer/config.toml"


def _config_path(args):
    return args.config or os.environ.get("QMS_SIGNER_CONFIG", DEFAULT_CONFIG)


def cmd_serve(args, cfg):
    os.environ["QMS_SIGNER_CONFIG"] = os.path.abspath(_config_path(args))
    argv = [sys.executable, "-m", "gunicorn", "--bind", args.bind,
            "--workers", str(args.workers), "--access-logfile", "-",
            "qms_signer.service.app:create_app()"]
    os.execv(sys.executable, argv)


def cmd_worker(args, cfg):
    from ..service.worker import Service, Worker
    worker = Worker(Service(cfg))
    if args.once:
        worker.run_once()
    else:
        worker.run()
    return 0


def cmd_check_config(args, cfg):
    from ..service.worker import Service
    svc = Service(cfg)
    print(f"configuration: {_config_path(args)}")
    print(f"service: {cfg.base_url}, state in {cfg.state_dir}")
    print(f"forgejo: {cfg.forgejo_url} (internal {cfg.forgejo_internal})")
    ok = True
    if not cfg.repos:
        print("repositories: none yet, so nothing can be signed (enrolment "
              "only); add a [[repo]] block once the genesis record is signed")
    for full, rc in cfg.repos.items():
        perms = svc.forgejo.repository(full).get("permissions") or {}
        print(f"repository: {full}, branch {rc.branch}, genesis "
              f"{rc.pins.genesis_commit[:12]}; the bot {cfg.bot_user} can "
              f"{'write' if perms.get('push') else 'NOT write'}")
        ok = ok and bool(perms.get("push"))
        ok = _check_login_systems(svc, full) and ok
    if cfg.auth.oidc:
        from ..service.auth.base import AuthFailure
        from ..service.auth.oidc import Provider
        provider = Provider(cfg.auth.oidc)
        try:
            meta = provider.metadata()
            keys = provider.keys().get("keys", [])
            print(f"institution login (OIDC): issuer {meta['issuer']}, "
                  f"{len(keys)} signing keys, client "
                  f"{cfg.auth.oidc.client_id}")
            if "auth_time" not in meta.get("claims_supported", [
                    "auth_time"]):
                print("problem: the provider does not list auth_time among "
                      "its claims (docs/login-system-requirements.md, L3)")
                ok = False
        except AuthFailure as e:
            print(f"problem: institution login (OIDC): {e.reason}")
            ok = False
    if cfg.auth.saml:
        ok = _check_saml(cfg) and ok
    ok = _check_confirm(cfg) and ok
    ok = _check_housekeeping(cfg) and ok
    print("ok" if ok else "problems found")
    return 0 if ok else 1


def _check_login_systems(svc, full):
    """Each institution login configured here is named in the
    `login_systems` of the policy in force, or its signatures would not
    count."""
    from ..core.errors import QmsError
    from ..service.auth.base import policy_login_system
    from ..service.reconcile import load_trusted
    cfg, mirror = svc.cfg, svc.mirrors[full]
    try:
        with mirror.lock():
            mirror.fetch_branch()
            mirror.sync_tags()
            _, config, errors = load_trusted(mirror.repo, mirror.branch_ref,
                                             mirror.cfg.pins)
    except QmsError as e:
        config, errors = None, [str(e)]
    if config is None:
        print(f"problem: {full}: the policy in force could not be read: "
              + "; ".join(errors))
        return False
    ok = True
    used = False
    for method, on in (("oidc", cfg.auth.oidc), ("saml", cfg.auth.saml)):
        if not on or method not in config.policy.methods_allowed:
            continue
        used = True
        if policy_login_system(cfg.auth, config.policy, method) is None:
            print(f"problem: {full}: the policy's login_systems does not "
                  f"name the {method.upper()} login system configured here "
                  "(the issuer or entity ID, and the name it knows "
                  "qms-signer by, must be the same in both)")
            ok = False
    if used and cfg.auth.auth_skew_s > config.policy.max_tsa_skew_s:
        print(f"problem: {full}: [auth] auth_skew_s ({cfg.auth.auth_skew_s}"
              " s) is larger than the policy's max_tsa_skew_s ("
              f"{config.policy.max_tsa_skew_s} s), so a login the service "
              "accepts could fail the verifier's check of the login time")
        ok = False
    if used:
        from ..core import sshsig
        confirmers = [fp for p, fp, _ in sshsig.allowed_signer_fingerprints(
            config.allowed_signers) if p == sshsig.CONFIRMER_PRINCIPAL]
        if not confirmers:
            print(f"problem: {full}: .qms/allowed_signers has no key for "
                  f"{sshsig.CONFIRMER_PRINCIPAL}, so no login-system key "
                  "can be confirmed")
            ok = False
        else:
            print(f"confirmer's key in {full}: {', '.join(confirmers)}")
    return ok


def _check_confirm(cfg):
    """The confirmer of login-system keys: needed as soon as anyone signs
    with the institution login."""
    cc = cfg.confirm
    if cc is None:
        if cfg.auth.oidc or cfg.auth.saml:
            print("problem: no [confirm] section: signatures made with the "
                  "institution login count only once the confirmer has "
                  "confirmed the login system's key")
            return False
        return True
    print(f"confirmer: the workflow {cc.workflow} of {cc.repository} (at "
          f"{cc.ref}), pushing as {cc.account}; asked after "
          f"{', '.join(str(s) for s in cc.retry_after_s)} s, given up "
          f"{cc.give_up_after_s} s after the last request")
    return True


def _check_housekeeping(cfg):
    a, fa, b = cfg.anchor, cfg.forgejo_audit, cfg.backup
    print("audit-log anchor: " + (
        "off (anchor_interval_days = 0)" if a.interval_days == 0 else
        f"at most every {a.interval_days} days"
        + (", only when the log has new entries" if a.only_with_activity
           else "")))
    print("Forgejo settings check: " + (
        "by hand only" if fa.interval_days == 0 or not fa.token else
        f"every {fa.interval_days} days")
        + ("" if fa.token or fa.interval_days == 0 else
           " (no [forgejo_audit] token_file)"))
    folder = cfg.backup_folder
    if b.interval_days == 0:
        print("backups: off (interval_days = 0)")
        return True
    try:
        folder.mkdir(parents=True, exist_ok=True)
        writable = os.access(folder, os.W_OK)
    except OSError:
        writable = False
    print(f"backups: every {b.interval_days} days into {folder}, keeping "
          f"{b.keep}" + ("" if writable else " (NOT writable)"))
    if not writable:
        print(f"problem: the backup folder {folder} cannot be written")
    return writable


def _check_saml(cfg):
    saml_cfg = cfg.auth.saml
    xmlsec = saml_cfg.xmlsec_binary or shutil.which("xmlsec1")
    if not xmlsec or not os.path.isfile(xmlsec):
        print("problem: institution login (SAML): the xmlsec1 program is "
              "not installed")
        return False
    try:
        from ..service.auth.base import AuthFailure
        from ..service.auth.saml import Provider
    except ImportError:
        print("problem: institution login (SAML): pysaml2 is not installed "
              "(the saml extra)")
        return False
    try:
        Provider(saml_cfg, f"{cfg.base_url}/auth/saml/acs").client()
    except AuthFailure as e:
        print(f"problem: institution login (SAML): {e.reason}")
        return False
    print(f"institution login (SAML): {saml_cfg.idp_entity_id}, as "
          f"{saml_cfg.sp_entity_id}; the person is "
          f"{saml_cfg.subject_attribute or 'the persistent NameID'}")
    return True


def cmd_audit_verify(args, cfg):
    from ..service import anchor, audit, db
    from ..service.worker import Service
    conn = db.connect(cfg.db_path)
    problems, count, last = audit.verify(conn)
    notes = []
    anchors = anchor.collect(Service(cfg), notes)
    problems += anchor.check(conn, anchors)
    for p in problems:
        print(f"problem: {p}")
    for n in notes:
        print(f"note: {n}")
    print(f"{count} entries; last hash {last}")
    newest, after = anchor.since_latest(conn, anchors)
    if newest:
        print(f"{len(anchors)} anchors; the latest, {newest.tag}, covers "
              f"entries up to {newest.entry}; {after} entries since")
    else:
        print(f"no anchors yet; {after} entries not anchored")
    print("ok" if not problems else "problems found")
    return 0 if not problems else 1


def cmd_anchor(args, cfg):
    from ..service import anchor, db
    from ..service.worker import Service
    svc = Service(cfg)
    try:
        data = anchor.make(svc, db.connect(cfg.db_path))
    except anchor.AnchorError as e:
        print(f"qms-signer: {e}", file=sys.stderr)
        return 1
    print(f"anchored entry {data['entry']} as {data['tag']} in "
          f"{', '.join(data['repos'])}")
    return 0


def cmd_forgejo_audit(args, cfg):
    from ..service import db, forgejo_audit
    from ..service.forgejo import Forgejo
    from ..service.worker import Service
    token = cfg.forgejo_audit.token
    if args.token_file:
        token = Path(args.token_file).read_text().strip()
    if not token:
        print("qms-signer: forgejo-audit needs a token: --token-file, or "
              "[forgejo_audit] token_file", file=sys.stderr)
        return 2
    api = Forgejo(cfg.forgejo_internal, token)
    if args.email:
        report = forgejo_audit.run_and_report(
            Service(cfg), db.connect(cfg.db_path), api)
    else:
        report = forgejo_audit.run(cfg, api)
    print(report.text())
    return 0 if report.ok else 1


def _day(value, end=False):
    from datetime import datetime, time, timezone
    day = datetime.strptime(value, "%Y-%m-%d").date()
    return datetime.combine(day, time.max if end else time.min,
                            tzinfo=timezone.utc)


def cmd_audit_report(args, cfg):
    from ..service import anchor, audit_pack, db
    from ..service.worker import Service
    sel = audit_pack.Selection(
        doc=args.doc, pull=args.pr, person=args.person,
        since=_day(args.since) if args.since else None,
        until=_day(args.until, end=True) if args.until else None)
    if not sel.describe():
        print("qms-signer: choose --doc, --pr, --person, --since or "
              "--until", file=sys.stderr)
        return 2
    full = args.repo or (next(iter(cfg.repos)) if len(cfg.repos) == 1
                         else None)
    if not cfg.repos:
        print("qms-signer: no repositories are configured yet",
              file=sys.stderr)
        return 2
    if full not in cfg.repos:
        print("qms-signer: --repo must name one of: "
              + ", ".join(cfg.repos), file=sys.stderr)
        return 2
    svc = Service(cfg)
    conn = db.connect(cfg.db_path)
    notes = []
    anchors = anchor.collect(svc, notes)
    pack = audit_pack.build(svc, conn, full, sel, anchors, notes)
    paths = audit_pack.write(svc, pack, args.output)
    bad = [s for s in pack.signatures if s.evidence[0] == "PROBLEM"]
    print(f"{len(pack.signatures)} signatures, {len(pack.entries)} log "
          f"entries; written to {paths[0].parent}")
    for s in bad:
        print(f"problem: {s.tag}: {s.evidence[1]}")
    for p in pack.chain + pack.anchor_problems:
        print(f"problem: {p}")
    for n in pack.notes:
        print(f"note: {n}")
    return 1 if bad or pack.chain or pack.anchor_problems else 0


def cmd_export(args, cfg):
    from ..service import db, export
    from ..service.worker import Service
    try:
        out = export.make(Service(cfg), db.connect(cfg.db_path),
                          args.folder, image=args.image, repos=args.repo,
                          packages=args.packages or os.environ.get(
                              "QMS_VERIFIER_PACKAGES"))
    except export.ExportError as e:
        print(f"qms-signer: {e}", file=sys.stderr)
        return 1
    print(f"archive written to {out}")
    if not args.image:
        print("note: no container image included (--image)")
    return 0


def cmd_verifier_packages(args, cfg):
    from ..service import verifier_packages
    count = verifier_packages.download(args.folder)
    print(f"{count} packages for Python {verifier_packages.PYTHON} written "
          f"to {args.folder}; give it to `qms-signer export --packages`")
    return 0


def cmd_backup(args, cfg):
    from ..service import backup, db
    from ..service.worker import Service
    dest = backup.make(Service(cfg), db.connect(cfg.db_path), args.folder)
    print(f"backed up to {dest}")
    return 0


def cmd_confirm_keys(args, cfg):
    from ..service import keyconfirm
    from ..service.worker import Service
    if cfg.confirm is None:
        print("qms-signer: there is no [confirm] section", file=sys.stderr)
        return 2
    svc = Service(cfg)
    conn = svc.connect()
    reopened = keyconfirm.ask_again(svc, conn)
    left = keyconfirm.sweep(svc, conn)
    print(f"{reopened} requests asked again; {left} waiting for the "
          "confirmer.  The worker records each confirmation as it arrives.")
    return 0


def cmd_unlock(args, cfg):
    from ..service import db
    from ..service.auth import base
    conn = db.connect(cfg.db_path)
    by = os.environ.get("SUDO_USER") or os.environ.get("USER") or "unknown"
    if base.unlock(conn, args.username, by=by):
        print(f"unlocked {args.username}")
        return 0
    print(f"qms-signer: {args.username} is not locked", file=sys.stderr)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="qms-signer", description=__doc__.split("\n\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", help="the configuration file")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the web app")
    serve.add_argument("--bind", default="127.0.0.1:8000")
    serve.add_argument("--workers", type=int, default=2)
    worker = sub.add_parser("worker", help="run the worker")
    worker.add_argument("--once", action="store_true",
                        help="sweep and check once, then exit")
    sub.add_parser("check-config", help="read and check the configuration")
    sub.add_parser("audit-verify", help="check the audit log's hash chain "
                   "against its anchors")
    sub.add_parser("anchor", help="anchor the audit log now")
    ar = sub.add_parser("audit-report", help="the audit pack for an "
                        "auditor")
    ar.add_argument("--repo", help="the repository (if several)")
    ar.add_argument("--doc", help="a document ID")
    ar.add_argument("--pr", type=int, help="a pull request number")
    ar.add_argument("--person", help="a signer registry ID")
    ar.add_argument("--since", help="YYYY-MM-DD")
    ar.add_argument("--until", help="YYYY-MM-DD")
    ar.add_argument("-o", "--output", required=True, help="the folder")
    ex = sub.add_parser("export", help="write an archive of the signed "
                        "documents")
    ex.add_argument("folder", help="where to write it")
    ex.add_argument("--repo", action="append", metavar="OWNER/NAME",
                    help="archive only this repository (repeatable); by "
                    "default, every one")
    ex.add_argument("--image", help="a saved container image to include "
                    "(docker save qms-signer:<version> -o FILE)")
    ex.add_argument("--packages", metavar="FOLDER", help="the package "
                    "files for checking SAML logins, made by "
                    "`verifier-packages` (default: QMS_VERIFIER_PACKAGES)")
    vp = sub.add_parser("verifier-packages", help="download the package "
                        "files an archive's verifier checks SAML logins "
                        "with")
    vp.add_argument("folder", help="where to put them")
    bk = sub.add_parser("backup", help="back up the service's own state")
    bk.add_argument("folder", nargs="?", help="where (default: [backup] "
                    "folder)")
    fa = sub.add_parser("forgejo-audit",
                        help="check Forgejo's settings against the checklist")
    fa.add_argument("--token-file", help="a read-only token of an account "
                    "that administers the repositories (default: "
                    "[forgejo_audit] token_file)")
    fa.add_argument("--email", action="store_true",
                    help="also record the run and email the report to QA")
    sub.add_parser("confirm-keys", help="ask the confirmer again about the "
                   "login-system keys it could not confirm")
    unlock = sub.add_parser("unlock", help="end a signing lockout")
    unlock.add_argument("username", help="the person's Forgejo username")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        if args.command == "verifier-packages":  # needs no configuration
            return cmd_verifier_packages(args, None)
        cfg = config_mod.load(_config_path(args))
        handler = {"serve": cmd_serve, "worker": cmd_worker,
                   "check-config": cmd_check_config,
                   "audit-verify": cmd_audit_verify,
                   "anchor": cmd_anchor,
                   "forgejo-audit": cmd_forgejo_audit,
                   "backup": cmd_backup,
                   "audit-report": cmd_audit_report,
                   "export": cmd_export,
                   "confirm-keys": cmd_confirm_keys,
                   "unlock": cmd_unlock}[args.command]
        return handler(args, cfg)
    except config_mod.ConfigError as e:
        print(f"qms-signer: {e}", file=sys.stderr)
        return 2
    except QmsError as e:
        print(f"qms-signer: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
