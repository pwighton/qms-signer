"""D1's exit checks, against a running demo.

    QMS_DEMO=native .venv/bin/python -m pytest tests/e2e -m demo

QMS_DEMO=native uses demo/native/env.sh's addresses and state folder;
QMS_DEMO=compose uses the compose addresses and expects QMS_DEMO_PINS to
name a copy of the pins (docker compose cp setup:/state/pins.toml .).
Without QMS_DEMO the tests are skipped (support/demo_env.py).
"""

import json
import os
import subprocess

import httpx
import pytest
from bs4 import BeautifulSoup

from qms_signer.cli.verify_main import main as qms_verify
from tests.support.browser import browser, forgejo_login_via_keycloak
from tests.support.demo_env import FORGEJO, REPO, needs_demo, pins_path

pytestmark = needs_demo


@pytest.fixture(scope="module")
def pins():
    return pins_path()


def test_alice_logs_in_through_keycloak_and_sees_the_first_release():
    client = browser()
    page = forgejo_login_via_keycloak(client, FORGEJO, "alice", "alice-demo")
    title = BeautifulSoup(page.text, "html.parser").title.get_text(strip=True)
    assert title.startswith("Alice Smith - Dashboard"), title
    pulls = client.get(f"{FORGEJO}/{REPO}/pulls")
    assert "First release of the QMS" in pulls.text
    # The login linked to the account the setup step made; no second one.
    admin = (os.environ.get("QMS_ADMIN_USER", "qms-admin"),
             os.environ.get("QMS_ADMIN_PASSWORD", "qms-admin-demo"))
    users = httpx.get(f"{FORGEJO}/api/v1/admin/users", auth=admin).json()
    assert sorted(u["login"] for u in users) == [
        "alice", "bob", "carol", "dave", "mallory", "qms-admin",
        "qms-auditor", "qms-bot", "qms-confirmer"]


def test_the_first_release_pull_request():
    pr = httpx.get(f"{FORGEJO}/api/v1/repos/{REPO}/pulls/1").json()
    assert pr["user"]["login"] == "alice" and pr["state"] == "open"
    assert (pr["head"]["ref"], pr["base"]["ref"]) == ("first-release", "main")
    files = httpx.get(f"{FORGEJO}/api/v1/repos/{REPO}/pulls/1/files").json()
    assert len(files) == 18  # QM-001, SOP-001 to SOP-016 and the figure


def test_qms_verify_passes_on_the_genesis_main(pins, tmp_path, capsys):
    clone = tmp_path / "obs-qms"
    subprocess.run(["git", "clone", "-q", f"{FORGEJO}/{REPO}.git",
                    str(clone)], check=True)
    code = qms_verify(["--repo", str(clone), "--pins", str(pins), "ref",
                       "origin/main"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "trust: genesis pins" in out
    assert "result: OK (0 of 0 documents complete)" in out

    # The first release holds the 17 documents, none signed yet.
    subprocess.run(["git", "-C", str(clone), "fetch", "-q", "origin",
                    "first-release"], check=True)
    code = qms_verify(["--repo", str(clone), "--pins", str(pins), "--json",
                       "ref", "--signatures-only", "FETCH_HEAD"])
    result = json.loads(capsys.readouterr().out)
    assert code == 1
    assert len(result["documents"]) == 17
    assert result["errors"] == []
    assert all(d["errors"] == [] and not d["signed"]
               for d in result["documents"])
