import json
import os
import subprocess

from qms_signer.cli.verify_main import main
from tests.support.demo import SOP_002


def run(capsys, *args):
    code = main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def sign_all(demo):
    return [demo.sign(SOP_002, p, r) for p, r in
            (("p-alice", "Author"), ("p-bob", "Approver"),
             ("p-carol", "QA Representative"))]


def test_ref_json_and_exit_codes(demo, capsys):
    code, out, _ = run(capsys, "--repo", str(demo.path), "--json", "ref")
    assert code == 1
    result = json.loads(out)
    assert result["ok"] is False
    assert result["trust_mode"] == "unchained-history"
    assert result["documents"][0]["doc_id"] == "SOP-002"

    sign_all(demo)
    code, out, _ = run(capsys, "--repo", str(demo.path), "--json", "ref",
                       "main")
    assert code == 0
    doc = json.loads(out)["documents"][0]
    assert doc["complete"] is True
    assert doc["rows"][2]["filled_by"]["person_id"] == "p-carol"
    assert doc["signatures"][0]["gen_time"].endswith("Z")


def test_ref_text_output(demo, capsys):
    sign_all(demo)
    code, out, _ = run(capsys, "--repo", str(demo.path), "ref")
    assert code == 0
    assert "WARNING: trust is taken from the ref's own history" in out
    assert "SOP-002  complete" in out
    assert "result: OK (1 of 1 documents complete)" in out


def test_tag_command(demo, capsys):
    names = sign_all(demo)
    code, out, _ = run(capsys, "--repo", str(demo.path), "--json", "tag",
                       names[1].sig)
    assert code == 0
    result = json.loads(out)
    assert result["valid"] is True and result["person_id"] == "p-bob"
    code, out, _ = run(capsys, "--repo", str(demo.path), "tag",
                       "sig/SOP-002/" + "0" * 40 + "/approver/p-bob")
    assert code == 1 and "no such tag" in out


def test_trust_file(demo, capsys, tmp_path):
    sign_all(demo)
    trust = {p: [demo.blob(p)] for p in (
        ".qms/policy.yaml", ".qms/signers.yaml", ".qms/allowed_signers",
        ".qms/tsa-roots.pem")}
    path = tmp_path / "trust.json"
    path.write_text(json.dumps({"version": 1, "trusted": trust}))
    code, out, _ = run(capsys, "--repo", str(demo.path), "--json",
                       "--trust-file", str(path), "ref")
    assert code == 0
    assert json.loads(out)["trust_mode"] == "explicit"

    trust[".qms/signers.yaml"] = ["0" * 40]
    path.write_text(json.dumps({"version": 1, "trusted": trust}))
    code, out, _ = run(capsys, "--repo", str(demo.path), "--json",
                       "--trust-file", str(path), "ref")
    assert code == 1
    assert "is not trusted" in json.loads(out)["errors"][0]


def test_usage_errors(tmp_path, capsys):
    code, _, err = run(capsys, "--repo", str(tmp_path), "--trust-file",
                       str(tmp_path / "missing.json"), "ref")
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
