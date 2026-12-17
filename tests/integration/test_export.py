"""The archive export (export.py): what goes in, that it checks out and a
changed byte shows, that the archived verifier runs on a bare Python with
nothing installed and reproduces the report, and that VERIFY.md's steps
check a signature as written."""

import io
import json
import re
import subprocess
import tarfile

import pytest

from qms_signer.service import export

from tests.support.demo import FIXTURES, QM_001, SOP_002, controlled_text
from tests.support.service import FULL

PYTHON = "/usr/bin/python3"  # 3.12, run with -S: no installed packages
REPO_DIR = FULL.replace("/", "__")


@pytest.fixture
def released(signing_harness):
    """main holds SOP-002 and QM-001 (with its figure), signed and filled."""
    h = signing_harness
    figure = (FIXTURES / "obs-qms/media/qm-fig1.png").read_bytes()
    h.demo.commit({SOP_002: controlled_text(SOP_002),
                   QM_001: controlled_text(QM_001),
                   "media/qm-fig1.png": figure}, "Release")
    for path in (SOP_002, QM_001):
        for pid, role in (("p-alice", "Author"), ("p-bob", "Approver"),
                          ("p-carol", "QA Representative")):
            h.demo.sign(path, pid, role)
    h.demo.fill(SOP_002, QM_001)
    h.publish_main()
    h.push_tags()
    return h


@pytest.fixture
def archive(released, tmp_path, verifier_packages):
    return export.make(released.svc, released.svc.connect(),
                       tmp_path / "out", packages=verifier_packages)


def test_what_the_archive_holds(archive):
    files = {p.relative_to(archive).as_posix() for p in archive.rglob("*")
             if p.is_file()}
    repo = f"repos/{REPO_DIR}"
    assert {f"{repo}/repo.bundle", f"{repo}/documents/{SOP_002}",
            f"{repo}/documents/{QM_001}",
            f"{repo}/documents/media/qm-fig1.png",
            f"{repo}/documents/.qms/policy.yaml",
            f"{repo}/signature-report.md", f"{repo}/signature-report.json",
            f"{repo}/pins.toml", f"{repo}/allowed_signers",
            f"{repo}/tsa-roots.pem", "audit/audit-log.jsonl",
            "audit/chain-status.txt", "software/verifier/yaml/__init__.py",
            "software/verifier/qms_signer/core/verify.py",
            "software/verifier/qms_signer/cli/verify_main.py",
            "README.md", "VERIFY.md", "MANIFEST.sha256",
            "MANIFEST.tsr"} <= files
    # The verifier only: not the web service, nor PyYAML's compiled part.
    assert not any("service" in f or f.endswith(".so") for f in files
                   if f.startswith("software/verifier/"))
    # The policy names a SAML login system, so the package files for
    # checking SAML replies are in.
    assert {"software/packages/requirements.txt"} <= files
    assert any(re.fullmatch(r"software/packages/pysaml2-[0-9.]+-.*\.whl", f)
               for f in files)
    readme = (archive / "README.md").read_text()
    assert "- No container image was included." in readme
    flat = " ".join(readme.split())
    assert (f"This folder is an archive of the repository {FULL}, kept at "
            "http://") in flat
    assert ('described in Forgejo as "QMS documents (test)", as of commit'
            in flat)
    # The released file, not a rendering of it.
    released_text = (archive / f"{repo}/documents/{SOP_002}").read_text()
    assert "| Approver | Bob Jones | Signed electronically" in released_text


def test_the_archive_checks_out_and_a_changed_byte_shows(archive):
    roots = (archive / f"repos/{REPO_DIR}/tsa-roots.pem").read_bytes()
    assert export.check(archive, roots) == []
    # README.md's commands, as written.
    readme = (archive / "README.md").read_text()
    script = "set -e\n" + "".join(re.findall(r"```sh\n(.*?)```", readme,
                                              re.S))
    run = subprocess.run(["bash", "-c", script], cwd=archive,
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert run.stdout == "Verification: OK\n"
    subprocess.run(["git", "bundle", "verify", "--quiet",
                    str(archive / f"repos/{REPO_DIR}/repo.bundle")],
                   check=True)
    doc = archive / f"repos/{REPO_DIR}/documents/{SOP_002}"
    data = bytearray(doc.read_bytes())
    data[100] ^= 1
    doc.write_bytes(bytes(data))
    assert export.check(archive, roots) == [
        f"repos/{REPO_DIR}/documents/{SOP_002} has changed"]


def test_the_archived_verifier_runs_without_installing_anything(archive,
                                                                 tmp_path):
    clone = tmp_path / "repo.git"
    subprocess.run(["git", "clone", "-q", "--mirror",
                    str(archive / f"repos/{REPO_DIR}/repo.bundle"),
                    str(clone)], check=True)
    run = subprocess.run(
        [PYTHON, "-S", "-m", "qms_signer.cli.verify_main", "--repo",
         str(clone), "--pins", str(archive / f"repos/{REPO_DIR}/pins.toml"),
         "--json", "report", "main", "--history"],
        env={"PATH": "/usr/bin:/bin",
             "PYTHONPATH": str(archive / "software/verifier")},
        cwd=tmp_path, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    now = json.loads(run.stdout)
    then = json.loads((archive / f"repos/{REPO_DIR}/signature-report.json")
                      .read_text())
    assert now["commit"] == then["commit"]
    assert now["documents"] == then["documents"]
    assert [d["complete"] for d in now["documents"]] == [True, True]


def test_the_package_files_unpack_as_verify_md_says(archive, tmp_path):
    """VERIFY.md's *Before you start* commands, as written, make pysaml2
    importable by a bare Python, and the verifier still runs with them."""
    text = (archive / "VERIFY.md").read_text()
    section = text.split("## Before you start", 1)[1].split("\n## ", 1)[0]
    [script] = re.findall(r"```sh\n(.*?)```", section, re.S)
    packages = tmp_path / "unpacked"
    script = script.replace("/tmp/qms-packages", str(packages))
    run = subprocess.run(["bash", "-c", "set -e\n" + script], cwd=archive,
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "PYTHONPATH=software/verifier:$QMS_PACKAGES" in text
    run = subprocess.run(
        [PYTHON, "-S", "-c", "import saml2.client, defusedxml, yaml, "
         "qms_signer.core.samlreply as s; s._library(); print('ok')"],
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH":
             f"{archive / 'software/verifier'}:{packages}"},
        cwd=tmp_path, capture_output=True, text=True)
    assert run.stdout == "ok\n", run.stderr


def test_an_archive_with_a_saml_login_needs_the_package_files(
        released, tmp_path, verifier_packages):
    with pytest.raises(export.ExportError, match="verifier-packages"):
        export.make(released.svc, released.svc.connect(), tmp_path / "out")
    assert not list((tmp_path / "out").iterdir())  # nothing written
    (tmp_path / "empty").mkdir()
    with pytest.raises(export.ExportError, match="no requirements.txt"):
        export.make(released.svc, released.svc.connect(), tmp_path / "out",
                    packages=tmp_path / "empty")


def test_verify_md_checks_a_signature_step_by_step(archive):
    text = (archive / "VERIFY.md").read_text()
    assert "There are two ways to check the signatures" in text
    assert "container image" not in text
    by_hand = text.split("## By hand", 1)[1]
    script = "set -e\n" + "\n".join(re.findall(r"```sh\n(.*?)```", by_hand,
                                               re.S))
    run = subprocess.run(["bash", "-c", script], cwd=archive,
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    out = run.stdout + run.stderr
    assert "Verification: OK" in out
    assert 'Good "git" signature for qms-signing-service' in out
    digest, content = re.findall(r"^([0-9a-f]{64})", out, re.M)[:2]
    assert digest == content  # the blob's SHA-256 is Content-SHA256
    assert "people:" in out  # the registry version the record names
    # Step 7: the login system's reply and the confirmer's record of its key.
    assert '"method": "oidc"' in out and '"reply": "' in out
    assert re.search(r"refs/tags/loginkey/oidc/[0-9a-f]{64}", out)


def test_chosen_repositories_only(released, tmp_path, verifier_packages):
    released.fake.description = ""  # then the name alone
    out = export.make(released.svc, released.svc.connect(),
                      tmp_path / "out", repos=[FULL, FULL],
                      packages=verifier_packages)
    assert [p.name for p in (out / "repos").iterdir()] == [REPO_DIR]
    flat = " ".join((out / "README.md").read_text().split())
    assert f"the repository {FULL}, as of commit" in flat
    with pytest.raises(export.ExportError,
                       match="other/repo: not a repository qms-signer looks "
                       f"after \\(it looks after {FULL}\\)"):
        export.make(released.svc, released.svc.connect(), tmp_path / "out",
                    repos=["other/repo"])
    assert len(list((tmp_path / "out").iterdir())) == 1  # nothing written


def test_a_container_image_can_be_included(released, tmp_path,
                                           verifier_packages):
    image = tmp_path / "qms-signer-image.tar"
    manifest = json.dumps([{"Config": "blobs/sha256/" + "ab" * 32,
                            "RepoTags": ["qms-signer:0.1.0"]}]).encode()
    with tarfile.open(image, "w") as tar:
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        tar.addfile(info, io.BytesIO(manifest))
    out = export.make(released.svc, released.svc.connect(),
                      tmp_path / "out", image=image,
                      packages=verifier_packages)
    assert (out / "software/qms-signer-image.tar").is_file()
    readme = " ".join((out / "README.md").read_text().split())
    assert f"`qms-signer:0.1.0` (sha256:{'ab' * 32})" in readme
    text = (out / "VERIFY.md").read_text()
    assert "There are three ways to check the signatures" in text
    assert "## With the archived container image" in text
    assert "docker load -i software/qms-signer-image.tar" in text
