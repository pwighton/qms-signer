import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.support.demo import SOP_002, DemoRepo, TestSigner
from tests.support.tsa_server import LocalTsa


# The verifier checks SAML replies with xmlsec1 (core/samlreply.py), which
# it finds by QMS_XMLSEC1 or on PATH; the tests may have it elsewhere.
try:
    from tests.support.fake_saml import xmlsec_binary
    if xmlsec_binary():
        os.environ.setdefault("QMS_XMLSEC1", xmlsec_binary())
except ImportError:  # without the saml extra
    pass


def _key(directory, name):
    path = Path(directory) / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                    "qms-signing-service", "-f", str(path)], check=True)
    public = path.with_suffix(".pub").read_text().split()
    return path, f"{public[0]} {public[1]}"


@pytest.fixture(scope="session")
def ssh_key(tmp_path_factory):
    folder = tmp_path_factory.mktemp("ssh")
    path, public = _key(folder, "service")
    # The confirmer of login-system keys has a key of its own, allowed
    # only in its own namespace.
    confirmer, confirmer_public = _key(folder, "confirmer")
    allowed = (f'qms-signing-service namespaces="git",'
               f'valid-after="20260101000000Z" {public}\n'
               f'qms-login-confirmer namespaces="qms-login-key",'
               f'valid-after="20260101000000Z" {confirmer_public}\n'
               ).encode()
    return SimpleNamespace(path=path, public=public, allowed_signers=allowed,
                           confirmer=confirmer)


@pytest.fixture(scope="session")
def rogue_key(tmp_path_factory):
    path, public = _key(tmp_path_factory.mktemp("ssh-rogue"), "rogue")
    return SimpleNamespace(path=path, public=public)


@pytest.fixture(scope="session")
def local_tsa(tmp_path_factory):
    server = LocalTsa(tmp_path_factory.mktemp("tsa") / "ca").start()
    yield server
    server.stop()


@pytest.fixture(scope="session")
def signer(ssh_key, local_tsa):
    return TestSigner(ssh_key.path, local_tsa.url, ssh_key.confirmer)


@pytest.fixture
def make_demo(tmp_path, signer, ssh_key, local_tsa):
    """Builds a demo repository; keyword arguments go to DemoRepo.create."""
    def make(**kw):
        kw.setdefault("allowed_signers", ssh_key.allowed_signers)
        kw.setdefault("tsa_roots", local_tsa.root_pem)
        return DemoRepo.create(tmp_path / "repo", signer, **kw)
    return make


@pytest.fixture
def demo(make_demo):
    return make_demo(docs=(SOP_002,))


@pytest.fixture
def harness(tmp_path, make_demo):
    """The service against a fake Forgejo; `main` holds only the .qms/
    files, as at genesis."""
    from tests.support.service import make_harness
    h = make_harness(tmp_path, make_demo)
    yield h
    h.fake.stop()


@pytest.fixture
def signing_harness(tmp_path, make_demo, ssh_key, local_tsa):
    """As `harness`, with the Forgejo password method switched on, the
    service key, and the test TSA."""
    from tests.support.service import make_harness
    h = make_harness(tmp_path, make_demo,
                     signing={"key": ssh_key.path, "tsa": local_tsa.url})
    yield h
    h.fake.stop()


@pytest.fixture
def confirm_logins(tmp_path, ssh_key, local_tsa):
    """Runs the confirmer, as its workflow would, on every login reply in
    the harness's "Forgejo"; returns the outcomes."""
    def run(h):
        from qms_signer import confirm
        from qms_signer.core.gitio import Repo
        from tests.support.demo import ISS

        def fetch(url):
            if isinstance(getattr(h.idp, "metadata", None), str):
                return h.idp.metadata.encode()
            return confirm.http_get(url.replace(ISS, h.idp.internal))

        path = tmp_path / "confirmer.git"
        repo = Repo(path)
        if not path.exists():
            path.mkdir()
            repo.run("init", "--quiet", "--bare")
        repo.run("fetch", "--quiet", "--force", str(h.remote),
                 "+refs/heads/main:refs/heads/main",
                 "+refs/tags/*:refs/tags/*")
        pins = next(iter(h.cfg.repos.values())).pins
        return [confirm.confirm(
            repo, "refs/heads/main", pins, tag.removeprefix("ev/"),
            ssh_key.confirmer, [local_tsa.url], push_url=str(h.remote),
            tagger="qms-confirm <qms-confirm@test>", fetch=fetch,
            xmlsec_binary=os.environ.get("QMS_XMLSEC1"))
            for tag in h.remote_git("tag", "-l", "ev/*").split()]
    return run


@pytest.fixture(scope="session")
def verifier_packages(tmp_path_factory):
    """A folder like the one `qms-signer verifier-packages` downloads, made
    without the network: each package pysaml2 needs, zipped up from the
    files installed here."""
    import importlib.metadata
    import zipfile
    from qms_signer.service import verifier_packages as vp
    folder = tmp_path_factory.mktemp("packages")
    for pin in vp.pinned():
        name, version = pin.split("==")
        dist = importlib.metadata.distribution(name)
        wheel = folder / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as z:
            for f in dist.files or []:
                path = Path(dist.locate_file(f))
                if path.is_file() and ".." not in f.parts and (
                        "__pycache__" not in f.parts):
                    z.write(path, f.as_posix())
    vp.write_requirements(folder)
    return folder
