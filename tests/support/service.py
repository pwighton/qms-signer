"""The service against a fake Forgejo API and a bare git repository.

The demo repository (support/demo.py) is where content is written and
signed; pushing it to the bare repository is what "Forgejo" then holds.
Emails are captured instead of sent.
"""

import subprocess
from pathlib import Path

from qms_signer.service.config import (Auth, Config, Notify, RepoConfig,
                                       Signing)
from qms_signer.service.worker import Service, Worker

from tests.support.fake_forgejo import BOT, TOKEN, FakeForgejo

FULL = "demo-institute/obs-qms"
BASE_URL = "http://signer.test"


class Harness:
    def __init__(self, tmp_path, demo, fake, signing=None):
        self.demo = demo
        self.fake = fake
        self.remote = Path(tmp_path) / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", str(self.remote)],
                       check=True)
        state = Path(tmp_path) / "state"
        self.cfg = Config(
            base_url=BASE_URL, state_dir=state, secret_key="test-secret",
            cookie_name="qms_signer_session",
            forgejo_url="http://forgejo.test",
            forgejo_internal=fake.url, bot_user=BOT["login"], bot_token=TOKEN,
            webhook_secret="hook-secret", oauth2_client_id="client-id",
            oauth2_client_secret="client-secret",
            repos={FULL: RepoConfig(FULL, "main", demo.pins)},
            notify=Notify(qa=["carol@demo.localhost"],
                          security=["security@demo.localhost"]))
        if signing:
            # Signing with the Forgejo password method: the service key and
            # the test TSA (conftest.py).
            self.cfg.auth = Auth(enabled=["forgejo"])
            self.cfg.signing = Signing(key_file=Path(signing["key"]),
                                       tagger="qms-signer <qms-signer@"
                                              "demo.localhost>")
            self.cfg.tsa_urls = [signing["tsa"]]
        self.svc = Service(self.cfg, remote_url=lambda rc: str(self.remote))
        self.sent = []
        self.svc.notifier.send = (
            lambda to, subject, body: self.sent.append((to, subject, body)))
        self.worker = Worker(self.svc)
        self.mirror = self.svc.mirrors[FULL]

    def push(self, *refspecs, force=True):
        args = ["push", "-q"] + (["--force"] if force else [])
        self.demo.git(*args, str(self.remote), *refspecs)

    def publish_main(self):
        self.push("HEAD:refs/heads/main")

    def branch(self, name):
        self.demo.git("checkout", "-q", "-B", name)

    def remote_git(self, *args):
        return subprocess.run(["git", "--git-dir", str(self.remote), *args],
                              check=True, capture_output=True
                              ).stdout.decode().strip()

    def open_pull(self, number, title="A change"):
        """Publishes the demo's HEAD as pull request `number`.  As in
        Forgejo, refs/pull/<n>/head follows the branch, including the bot's
        fill commit."""
        head = self.demo.head
        self.push(f"HEAD:refs/heads/topic{number}")
        self.remote_git("symbolic-ref", f"refs/pull/{number}/head",
                        f"refs/heads/topic{number}")
        if number in self.fake.pulls:
            self.fake.pulls[number]["head"]["sha"] = head
        else:
            self.fake.add_pull(number, head, branch=f"topic{number}",
                               title=title)
        return head

    def push_tags(self):
        self.push("refs/tags/*:refs/tags/*", force=False)

    def check(self, number):
        return self.worker.check_pull(FULL, number)


def make_harness(tmp_path, make_demo, signing=None, **demo_kw):
    demo_kw.setdefault("docs", ())
    demo = make_demo(**demo_kw)
    fake = FakeForgejo(FULL).start()
    harness = Harness(tmp_path, demo, fake, signing)
    harness.publish_main()
    return harness
