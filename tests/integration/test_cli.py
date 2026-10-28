import json
import os
import shutil
import subprocess

import pytest

from qms_signer.cli.verify_main import main
from qms_signer.core.trust import Pins
from tests.support.demo import SOP_002


def run(capsys, *args):
    code = main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def pins(demo, tmp_path):
    path = tmp_path / "pins.toml"
    path.write_text(demo.pins.to_toml())
    return str(path)


def sign_all(demo):
    return [demo.sign(SOP_002, p, r) for p, r in
            (("p-alice", "Author"), ("p-bob", "Approver"),
             ("p-carol", "QA Representative"))]


def test_pins_are_required(demo, capsys):
    code, _, err = run(capsys, "--repo", str(demo.path), "ref")
    assert code == 2 and "no genesis pins" in err


def test_pins_from_the_environment(demo, pins, capsys, monkeypatch):
    monkeypatch.setenv("QMS_VERIFY_PINS", pins)
    code, out, _ = run(capsys, "--repo", str(demo.path), "--json", "ref")
    assert json.loads(out)["trust_mode"] == "genesis"


def test_trust_init_writes_the_pins(demo, capsys):
    code, out, _ = run(capsys, "--repo", str(demo.path), "trust", "--init")
    assert code == 0
    assert Pins.from_toml(out) == demo.pins


def test_ref_json_and_exit_codes(demo, pins, capsys):
    base = ["--repo", str(demo.path), "--pins", pins, "--json"]
    code, out, _ = run(capsys, *base, "ref")
    assert code == 1
    result = json.loads(out)
    assert result["ok"] is False and result["trust_mode"] == "genesis"
    assert result["documents"][0]["doc_id"] == "SOP-002"

    sign_all(demo)
    code, out, _ = run(capsys, *base, "ref", "--signatures-only")
    assert code == 0  # as on a pull request: the table is not checked
    code, out, _ = run(capsys, *base, "ref")
    assert code == 1  # on main, the blank table does not match
    doc = json.loads(out)["documents"][0]
    assert doc["signed"] is True and doc["complete"] is False
    assert "is blank, but is signed by Alice Smith" in doc["table_errors"][0]


def test_fill_and_clear(demo, pins, capsys):
    sign_all(demo)
    code, out, _ = run(capsys, "--repo", str(demo.path), "--pins", pins,
                       "fill", SOP_002)
    assert code == 0 and "3 of 3 Approvals rows filled" in out
    text = (demo.path / SOP_002).read_text()
    assert "| QA Representative | Carol Diaz | Signed electronically (QA " \
           "Approval), " in text
    demo.commit({}, "Fill")
    code, out, _ = run(capsys, "--repo", str(demo.path), "--pins", pins,
                       "ref", "main")
    assert code == 0 and "result: OK (1 of 1 documents complete)" in out

    code, out, _ = run(capsys, "--repo", str(demo.path), "clear", SOP_002)
    assert code == 0
    assert "| QA Representative |  |  |" in (demo.path / SOP_002).read_text()


def test_tag_command(demo, pins, capsys):
    names = sign_all(demo)
    base = ["--repo", str(demo.path), "--pins", pins]
    code, out, _ = run(capsys, *base, "--json", "tag", names[1].sig)
    assert code == 0
    result = json.loads(out)
    assert result["valid"] is True and result["person_id"] == "p-bob"
    assert {c["result"] for c in result["checks"]} == {"pass",
                                                       "not checked"}
    code, out, _ = run(capsys, *base, "tag",
                       "sig/SOP-002/" + "0" * 40 + "/approver/p-bob")
    assert code == 1 and "no such tag" in out


def test_trust_history_is_labelled(demo, capsys):
    sign_all(demo)
    demo.fill(SOP_002)
    code, out, _ = run(capsys, "--repo", str(demo.path), "--trust-history",
                       "ref")
    assert code == 0
    assert "WARNING: trust is taken from the ref's own history" in out


def test_trust_command(demo, pins, capsys):
    demo.commit({".qms/signers.yaml": "version: 1\npeople: []\n"},
                "Unsigned registry change")
    code, out, _ = run(capsys, "--repo", str(demo.path), "--pins", pins,
                       "trust")
    assert code == 1
    assert "NOT BELIEVED: not signed under the configuration in force" in out


def test_report(demo, pins, capsys, tmp_path):
    sign_all(demo)
    demo.fill(SOP_002)
    report = tmp_path / "report.md"
    code, _, _ = run(capsys, "--repo", str(demo.path), "--pins", pins,
                     "report", "--doc", "SOP-002", "-o", str(report))
    assert code == 0
    text = report.read_text()
    assert text.startswith("# Signature report")
    assert "| Result | OK (1 of 1 documents complete) |" in text

    # The report's JSON is the ref JSON, with what the report adds.
    code, out, _ = run(capsys, "--repo", str(demo.path), "--pins", pins,
                       "--json", "report")
    report_json = json.loads(out)
    code, out, _ = run(capsys, "--repo", str(demo.path), "--pins", pins,
                       "--json", "ref")
    assert report_json["documents"] == json.loads(out)["documents"]
    assert report_json["service_keys"][0]["principal"] == (
        "qms-signing-service")


def test_usage_errors(tmp_path, capsys):
    code, _, err = run(capsys, "--repo", str(tmp_path), "--pins",
                       str(tmp_path / "missing.toml"), "ref")
    assert code == 2 and "qms-verify:" in err


def test_git_verify_tag_accepts_our_blob_tags(demo, ssh_key, tmp_path):
    names = sign_all(demo)
    allowed = tmp_path / "allowed_signers"
    allowed.write_bytes(ssh_key.allowed_signers)
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM="1")
    proc = subprocess.run(
        ["git", "-C", str(demo.path), "-c",
         f"gpg.ssh.allowedSignersFile={allowed}", "verify-tag", names[0].sig],
        capture_output=True, text=True, env=env)
    assert proc.returncode == 0, proc.stderr
    assert 'Good "git" signature for qms-signing-service' in proc.stderr


@pytest.mark.skipif(shutil.which("pandoc") is None,
                    reason="pandoc is not installed")
def test_the_report_is_well_formed_markdown(demo, pins, capsys, tmp_path):
    # qms-signer does not need pandoc; this only checks the Markdown.
    sign_all(demo)
    report = tmp_path / "report.md"
    run(capsys, "--repo", str(demo.path), "--pins", pins, "report",
        "-o", str(report))
    html = tmp_path / "report.html"
    subprocess.run(["pandoc", str(report), "-o", str(html)], check=True)
    assert "<h1" in html.read_text() and "Signature report" in (
        html.read_text())
