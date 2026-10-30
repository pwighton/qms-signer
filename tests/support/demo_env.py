"""Where a running demo is, for the end-to-end tests.

QMS_DEMO=native reads the addresses from demo/native/env.sh's variables
(source it first, with the same QMS_NATIVE_PORT_OFFSET as the services), or
uses the default ports.  QMS_DEMO=compose uses the compose addresses and
expects QMS_DEMO_PINS to name a copy of the genesis pins.
"""

import os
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
