"""qms-signer: the signing service.

    qms-signer serve [--bind ADDR] [--workers N]   the web app (gunicorn)
    qms-signer worker [--once]                     sweeps and checks
    qms-signer check-config                        read and check the config

The configuration file is --config FILE, or the file named by
QMS_SIGNER_CONFIG, or /etc/qms-signer/config.toml.  Milestone M3 provides
these three commands; the others in the design plan arrive later.

Exit status: 0 on success, 1 when a check fails, 2 for usage or
configuration errors.
"""

import argparse
import logging
import os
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
    print("ok" if ok else "problems found")
    return 0 if ok else 1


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
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        cfg = config_mod.load(_config_path(args))
        handler = {"serve": cmd_serve, "worker": cmd_worker,
                   "check-config": cmd_check_config}[args.command]
        return handler(args, cfg)
    except config_mod.ConfigError as e:
        print(f"qms-signer: {e}", file=sys.stderr)
        return 2
    except QmsError as e:
        print(f"qms-signer: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
