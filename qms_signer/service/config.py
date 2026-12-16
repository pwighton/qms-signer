"""The service's configuration file (design plan, *Code layout*, Service
config), read with tomllib.

Secrets are kept in separate files, named here, so the configuration itself
can be shown and reviewed.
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
class Oidc:
    """The institution's OpenID Connect provider (design plan,
    *Re-authentication methods*).  `issuer` is the public issuer named in
    ID tokens; `internal_url` is where the service fetches the discovery
    document, keys and tokens (the same unless a proxy splits them)."""
    issuer: str
    internal_url: str
    client_id: str
    client_secret: str
    require_amr_any: list[str] = field(default_factory=list)
    require_acr: list[str] = field(default_factory=list)

    @property
    def discovery_url(self):
        return f"{self.internal_url}/.well-known/openid-configuration"


@dataclass
class Saml:
    """The institution's SAML identity provider (design plan,
    *Re-authentication methods*).  Its metadata, fetched from
    `idp_metadata_url`, must state `idp_entity_id`.  The person is the
    persistent NameID, or the attribute `subject_attribute` when set (an
    attribute can be known before a person's first login).
    `require_authn_context` demands one of these AuthnContextClassRefs,
    when the institution requires two-factor for signing."""
    sp_entity_id: str
    idp_entity_id: str
    idp_metadata_url: str
    subject_attribute: str | None = None
    require_authn_context: list[str] = field(default_factory=list)
    xmlsec_binary: str | None = None  # None: found on PATH


@dataclass
class Auth:
    """Re-authentication settings (design plan, *Re-authentication
    methods*)."""
    enabled: list[str] = field(default_factory=list)
    intent_ttl_s: int = 600
    max_auth_age_s: int = 120
    auth_skew_s: int = 60
    max_failures: int = 5
    failure_window_s: int = 900
    lockout_s: int = 1800
    max_items_per_reauth: int | None = None  # None: all rows of one PR
    forgejo_source_ids: list[int] = field(default_factory=lambda: [0])
    oidc: Oidc | None = None
    saml: Saml | None = None


@dataclass
class Signing:
    key_file: Path | None = None
    principal: str = "qms-signing-service"
    tagger: str = "qms-signer <qms-signer@localhost>"


@dataclass
class AuditAnchor:
    """How often the audit log is anchored (design plan, *The audit log*;
    WI-003): at most once per `interval_days` (0: never automatically), and
    with `only_with_activity`, only when the log has new entries."""
    interval_days: int = 1
    only_with_activity: bool = True


@dataclass
class ForgejoAudit:
    """The weekly check of Forgejo's settings (WI-003).  It runs
    automatically only with a token: a read-only token of an account that
    administers the repositories the service looks after."""
    interval_days: int = 7
    token: str | None = None


@dataclass
class Backup:
    """The worker's backups of the service's own state (WI-003); 0: none
    automatically.  `folder` None means `<state_dir>/backups`."""
    interval_days: int = 1
    folder: Path | None = None
    keep: int = 14


@dataclass
class Confirm:
    """The confirmer of login-system keys (keyconfirm.py): the repository
    and workflow the bot starts, the account that workflow pushes as, when
    to ask again, and how long after the last try to give up."""
    repository: str
    workflow: str = "confirm.yml"
    ref: str = "main"
    account: str = "qms-confirmer"
    retry_after_s: tuple = (0, 120, 600)
    give_up_after_s: int = 600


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
    auth: Auth = field(default_factory=Auth)
    signing: Signing = field(default_factory=Signing)
    tsa_urls: list[str] = field(default_factory=list)
    pr_sweep_s: int = 120
    main_check_s: int = 900
    session_minutes: int = 30
    anchor: AuditAnchor = field(default_factory=AuditAnchor)
    forgejo_audit: ForgejoAudit = field(default_factory=ForgejoAudit)
    backup: Backup = field(default_factory=Backup)
    confirm: Confirm | None = None
    source: Path | None = None  # the file it was read from
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def secure_cookies(self):
        return self.base_url.startswith("https://")

    @property
    def db_path(self):
        return self.state_dir / "qms-signer.db"

    @property
    def backup_folder(self):
        return self.backup.folder or self.state_dir / "backups"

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
    """The repositories qms-signer looks after.  None at first: until the
    genesis record is signed, the service only enrols signers (design
    plan, Rollout Phases 3 and 4)."""
    entries = doc.get("repo", [])
    if not isinstance(entries, list):
        raise ConfigError("[[repo]] must be a list of tables")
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


METHODS = ("oidc", "saml", "forgejo")


def _auth(doc):
    table = doc.get("auth", {})
    enabled = list(table.get("enabled", []))
    for m in enabled:
        if m not in METHODS:
            raise ConfigError(f"[auth] enabled: unknown method {m!r}")
    items = table.get("max_items_per_reauth")
    if items is not None and (not isinstance(items, int) or items <= 0):
        raise ConfigError("[auth] max_items_per_reauth must be a positive "
                          "integer")
    sources = table.get("forgejo", {}).get("allowed_source_ids", [0])
    if not isinstance(sources, list) or not all(
            isinstance(x, int) for x in sources):
        raise ConfigError("[auth.forgejo] allowed_source_ids must be a list "
                          "of integers")
    oidc = None
    if "oidc" in enabled:
        o = table.get("oidc")
        if not isinstance(o, dict):
            raise ConfigError("[auth] enables oidc, so it needs [auth.oidc]")
        issuer = _str(o, "issuer", "auth.oidc").rstrip("/")
        acr = o.get("require_acr", [])
        oidc = Oidc(
            issuer=issuer,
            internal_url=o.get("internal_url", issuer).rstrip("/"),
            client_id=_str(o, "client_id", "auth.oidc"),
            client_secret=_secret(o, "client_secret_file", "auth.oidc"),
            require_amr_any=list(o.get("require_amr_any", [])),
            require_acr=[acr] if isinstance(acr, str) else list(acr))
    saml = None
    if "saml" in enabled:
        o = table.get("saml")
        if not isinstance(o, dict):
            raise ConfigError("[auth] enables saml, so it needs [auth.saml]")
        contexts = o.get("require_authn_context", [])
        saml = Saml(
            sp_entity_id=_str(o, "sp_entity_id", "auth.saml"),
            idp_entity_id=_str(o, "idp_entity_id", "auth.saml"),
            idp_metadata_url=_str(o, "idp_metadata_url", "auth.saml"),
            subject_attribute=o.get("subject_attribute") or None,
            require_authn_context=([contexts] if isinstance(contexts, str)
                                   else list(contexts)),
            xmlsec_binary=o.get("xmlsec_binary") or None)
    return Auth(
        oidc=oidc,
        saml=saml,
        enabled=enabled,
        intent_ttl_s=_int(table, "intent_ttl_s", "auth", 600),
        max_auth_age_s=_int(table, "max_auth_age_s", "auth", 120),
        auth_skew_s=_int(table, "auth_skew_s", "auth", 60),
        max_failures=_int(table, "max_failures", "auth", 5),
        failure_window_s=_int(table, "failure_window_s", "auth", 900),
        lockout_s=_int(table, "lockout_s", "auth", 1800),
        max_items_per_reauth=items,
        forgejo_source_ids=sources)


def _count(table, key, section, default):
    """A whole number of zero or more (0 switches a schedule off)."""
    value = table.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ConfigError(f"[{section}] {key} must be 0 or more")
    return value


def _flag(table, key, section, default):
    value = table.get(key, default)
    if not isinstance(value, bool):
        raise ConfigError(f"[{section}] {key} must be true or false")
    return value


def _housekeeping(doc):
    audit = doc.get("audit", {})
    anchor = AuditAnchor(
        interval_days=_count(audit, "anchor_interval_days", "audit", 1),
        only_with_activity=_flag(audit, "anchor_only_with_activity",
                                 "audit", True))
    fa = doc.get("forgejo_audit", {})
    token = (_secret(fa, "token_file", "forgejo_audit")
             if fa.get("token_file") else None)
    forgejo_audit = ForgejoAudit(
        interval_days=_count(fa, "interval_days", "forgejo_audit", 7),
        token=token)
    b = doc.get("backup", {})
    backup = Backup(
        interval_days=_count(b, "interval_days", "backup", 1),
        folder=Path(b["folder"]) if b.get("folder") else None,
        keep=_int(b, "keep", "backup", 14))
    return anchor, forgejo_audit, backup


def _confirm(doc):
    table = doc.get("confirm")
    if table is None:
        return None
    repository = _str(table, "repository", "confirm")
    if repository.count("/") != 1:
        raise ConfigError("[confirm] repository must be owner/name")
    retries = table.get("retry_after_s", [0, 120, 600])
    if (not isinstance(retries, list) or not retries or any(
            not isinstance(r, int) or isinstance(r, bool) or r < 0
            for r in retries) or retries != sorted(retries)):
        raise ConfigError("[confirm] retry_after_s must be a rising list of "
                          "seconds")
    return Confirm(
        repository=repository,
        workflow=table.get("workflow", "confirm.yml"),
        ref=table.get("ref", "main"),
        account=table.get("account", "qms-confirmer"),
        retry_after_s=tuple(retries),
        give_up_after_s=_int(table, "give_up_after_s", "confirm", 600))


def _signing(doc):
    table = doc.get("signing", {})
    key = table.get("key_file")
    return Signing(
        key_file=Path(key) if key else None,
        principal=table.get("principal", "qms-signing-service"),
        tagger=table.get("tagger", "qms-signer <qms-signer@localhost>"))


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
    anchor, forgejo_audit, backup = _housekeeping(doc)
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
        auth=_auth(doc),
        signing=_signing(doc),
        tsa_urls=list(doc.get("tsa", {}).get("urls", [])),
        pr_sweep_s=_int(timing, "pr_sweep_s", "timing", 120),
        main_check_s=_int(timing, "main_check_s", "timing", 900),
        session_minutes=_int(service, "session_minutes", "service", 30),
        anchor=anchor,
        forgejo_audit=forgejo_audit,
        backup=backup,
        confirm=_confirm(doc),
        raw=doc,
    )


def load(path):
    try:
        text = Path(path).read_text()
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror}") from None
    cfg = parse(text)
    cfg.source = Path(path)
    return cfg
