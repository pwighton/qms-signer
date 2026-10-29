"""The service's configuration file (design plan, *Code layout*, Service
config), read with tomllib.

Secrets are kept in separate files, named here, so the configuration itself
can be shown and reviewed.  Sections for later milestones (`[signing]`,
`[tsa]`, `[auth]`) are kept as read, for those milestones to check.
"""

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from ..core.docparse import CONFIG_FILES
from ..core.errors import QmsError
from ..core.trust import Pins


class ConfigError(QmsError):
    """The service's configuration is missing or invalid."""


@dataclass(frozen=True)
class RepoConfig:
    full_name: str
    branch: str
    pins: Pins

    @property
    def owner(self):
        return self.full_name.split("/")[0]

    @property
    def name(self):
        return self.full_name.split("/")[1]


@dataclass
class Notify:
    smtp_host: str | None = None
    smtp_port: int = 25
    sender: str = "qms-signer@localhost"
    qa: list[str] = field(default_factory=list)
    security: list[str] = field(default_factory=list)


@dataclass
class Config:
    base_url: str
    state_dir: Path
    secret_key: str
    cookie_name: str
    forgejo_url: str
    forgejo_internal: str
    bot_user: str
    bot_token: str
    webhook_secret: str
    oauth2_client_id: str
    oauth2_client_secret: str
    repos: dict[str, RepoConfig]
    notify: Notify
    pr_sweep_s: int = 120
    main_check_s: int = 900
    session_minutes: int = 30
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def secure_cookies(self):
        return self.base_url.startswith("https://")

    @property
    def db_path(self):
        return self.state_dir / "qms-signer.db"

    def repo(self, owner, name):
        return self.repos.get(f"{owner}/{name}")


def _table(doc, key, where="the configuration"):
    value = doc.get(key)
    if not isinstance(value, dict):
        raise ConfigError(f"{where} needs a [{key}] table")
    return value


def _str(table, key, section):
    value = table.get(key)
    if not isinstance(value, str) or not value:
        raise ConfigError(f"[{section}] needs {key} (a string)")
    return value


def _int(table, key, section, default):
    value = table.get(key, default)
    if not isinstance(value, int) or value <= 0:
        raise ConfigError(f"[{section}] {key} must be a positive integer")
    return value


def _secret(table, key, section):
    path = Path(_str(table, key, section))
    try:
        value = path.read_text().strip()
    except OSError as e:
        raise ConfigError(f"[{section}] {key}: cannot read {path}: "
                          f"{e.strerror}") from None
    if not value:
        raise ConfigError(f"[{section}] {key}: {path} is empty")
    return value


def _repos(doc):
    entries = doc.get("repo")
    if not isinstance(entries, list) or not entries:
        raise ConfigError("the configuration needs at least one [[repo]]")
    repos = {}
    for entry in entries:
        full = _str(entry, "full_name", "repo")
        if full.count("/") != 1:
            raise ConfigError(f"[[repo]] full_name {full!r} is not owner/name")
        blobs = entry.get("genesis_blobs")
        if not isinstance(blobs, dict) or set(blobs) != set(CONFIG_FILES):
            raise ConfigError(f"[[repo]] {full}: genesis_blobs must name the "
                              "four .qms/ files")
        pins = Pins(_str(entry, "genesis_commit", "repo"), dict(blobs))
        repos[full] = RepoConfig(full, entry.get("branch", "main"), pins)
    return repos


def parse(text):
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"configuration: {e}") from None
    service = _table(doc, "service")
    forgejo = _table(doc, "forgejo")
    notify = doc.get("notify", {})
    timing = doc.get("timing", {})
    base_url = _str(service, "base_url", "service").rstrip("/")
    return Config(
        base_url=base_url,
        state_dir=Path(_str(service, "state_dir", "service")),
        secret_key=_secret(service, "secret_key_file", "service"),
        cookie_name=service.get("cookie_name", "qms_signer_session"),
        forgejo_url=_str(forgejo, "url", "forgejo").rstrip("/"),
        forgejo_internal=forgejo.get("internal_url",
                                     forgejo["url"]).rstrip("/"),
        bot_user=_str(forgejo, "bot_user", "forgejo"),
        bot_token=_secret(forgejo, "token_file", "forgejo"),
        webhook_secret=_secret(forgejo, "webhook_secret_file", "forgejo"),
        oauth2_client_id=_str(forgejo, "oauth2_client_id", "forgejo"),
        oauth2_client_secret=_secret(forgejo, "oauth2_client_secret_file",
                                     "forgejo"),
        repos=_repos(doc),
        notify=Notify(
            smtp_host=notify.get("smtp_host"),
            smtp_port=notify.get("smtp_port", 25),
            sender=notify.get("from", "qms-signer@localhost"),
            qa=list(notify.get("qa", [])),
            security=list(notify.get("security", [])),
        ),
        pr_sweep_s=_int(timing, "pr_sweep_s", "timing", 120),
        main_check_s=_int(timing, "main_check_s", "timing", 900),
        session_minutes=_int(service, "session_minutes", "service", 30),
        raw=doc,
    )


def load(path):
    try:
        text = Path(path).read_text()
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror}") from None
    return parse(text)
