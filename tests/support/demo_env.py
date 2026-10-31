"""Where a running demo is, for the end-to-end tests.

QMS_DEMO=native reads the addresses from demo/native/env.sh's variables
(source it first, with the same QMS_NATIVE_PORT_OFFSET as the services), or
uses the default ports.  QMS_DEMO=compose uses the compose addresses and
expects QMS_DEMO_PINS to name a copy of the genesis pins.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODE = os.environ.get("QMS_DEMO")
REPO = "demo-institute/obs-qms"

needs_demo = [pytest.mark.demo,
              pytest.mark.skipif(not MODE, reason="QMS_DEMO is not set")]

_NATIVE = {"QMS_FORGEJO_URL": "http://localhost:3000",
           "QMS_SIGNER_URL": "http://localhost:8000",
           "QMS_MAILPIT_URL": "http://localhost:8025",
           "QMS_KEYCLOAK_URL": "http://localhost:8080"}
_COMPOSE = {"QMS_FORGEJO_URL": "http://forgejo.localhost:3000",
            "QMS_SIGNER_URL": "http://signer.localhost:8000",
            "QMS_MAILPIT_URL": "http://mail.localhost:8025",
            "QMS_KEYCLOAK_URL": "http://keycloak.localhost:8080"}


def url(name):
    if MODE == "native":
        return os.environ.get(name, _NATIVE[name])
    return _COMPOSE[name]


FORGEJO = url("QMS_FORGEJO_URL")
SIGNER = url("QMS_SIGNER_URL")
MAILPIT = url("QMS_MAILPIT_URL")
KEYCLOAK_ISSUER = f"{url('QMS_KEYCLOAK_URL')}/realms/demo"


def pins_path():
    if MODE == "native":
        state = Path(os.environ.get("QMS_NATIVE_STATE",
                                    ROOT / "demo/native/state"))
        return state / "signer/pins.toml"
    return Path(os.environ["QMS_DEMO_PINS"])


def signer_cli(*args, fetch=None, local=None):
    """Runs `qms-signer` where the demo's service runs: here in native
    mode, in the signer-web container with compose.  `fetch` names a path
    the command wrote (in the container, for compose) to copy to `local`.
    Returns the CompletedProcess."""
    if MODE == "native":
        config = os.environ.get("QMS_SIGNER_CONFIG",
                                ROOT / "demo/native/state/signer/config.toml")
        run = subprocess.run([sys.executable, "-m",
                              "qms_signer.cli.signer_main", "--config",
                              str(config), *args], capture_output=True,
                             text=True, cwd=ROOT)
        if fetch:
            subprocess.run(["cp", "-r", fetch, str(local)], check=True)
        return run
    compose = ["docker", "compose", "-f",
               str(ROOT / "demo/docker-compose.yml")]
    run = subprocess.run([*compose, "exec", "-T", "signer-web", "qms-signer",
                          "--config", "/state/config.toml", *args],
                         capture_output=True, text=True)
    if fetch:
        subprocess.run([*compose, "cp", f"signer-web:{fetch}", str(local)],
                       check=True)
    return run
