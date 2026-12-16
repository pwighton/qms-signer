import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.support.demo import SOP_002, DemoRepo, TestSigner
from tests.support.tsa_server import LocalTsa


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
    return TestSigner(ssh_key.path, local_tsa.url)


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
