"""qms-signer: the signing service.

    qms-signer serve [--bind ADDR] [--workers N]   the web app (gunicorn)
    qms-signer worker [--once]                     sweeps and checks
    qms-signer check-config                        read and check the config
    qms-signer audit-verify                        check the audit log chain
    qms-signer unlock USERNAME                     end a signing lockout

The configuration file is --config FILE, or the file named by
QMS_SIGNER_CONFIG, or /etc/qms-signer/config.toml.  The other commands in
the design plan (audit-report, export, forgejo-audit) arrive with M7.

Exit status: 0 on success, 1 when a check fails, 2 for usage or
configuration errors.
"""

import argparse
import logging
import os
import shutil
import sys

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
    for full, rc in cfg.repos.items():
        perms = svc.forgejo.repository(full).get("permissions") or {}
        print(f"repository: {full}, branch {rc.branch}, genesis "
              f"{rc.pins.genesis_commit[:12]}; the bot {cfg.bot_user} can "
              f"{'write' if perms.get('push') else 'NOT write'}")
        ok = ok and bool(perms.get("push"))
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
    print("ok" if ok else "problems found")
    return 0 if ok else 1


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
    from ..service import audit, db
    conn = db.connect(cfg.db_path)
    problems, count, last = audit.verify(conn)
    for p in problems:
        print(f"problem: {p}")
    print(f"{count} entries; last hash {last}")
    print("ok" if not problems else "the chain is broken")
    return 0 if not problems else 1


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
    sub.add_parser("audit-verify", help="check the audit log's hash chain")
    unlock = sub.add_parser("unlock", help="end a signing lockout")
    unlock.add_argument("username", help="the person's Forgejo username")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        cfg = config_mod.load(_config_path(args))
        handler = {"serve": cmd_serve, "worker": cmd_worker,
                   "check-config": cmd_check_config,
                   "audit-verify": cmd_audit_verify,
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
