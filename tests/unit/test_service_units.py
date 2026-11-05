"""Service pieces that need no Forgejo: configuration, the comment's "what
changed" lines, the signing page's reasons, and alert de-duplication."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from qms_signer.core.policy import parse_policy, parse_registry
from qms_signer.core.requirements import Candidate
from qms_signer.service import config as config_mod
from qms_signer.service import db
from qms_signer.service.ceremony import why_not
from qms_signer.service.notify import alert
from qms_signer.service.reconcile import marker, read_marker, what_changed

from tests.support.demo import POLICY, REGISTRY, dump_yaml, registry_with

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)


# --- configuration ----------------------------------------------------------

def _config_text(tmp_path, **override):
    for name in ("secret", "token", "hook", "oauth"):
        (tmp_path / name).write_text(f"{name}-value\n")
    blobs = "\n".join(f'"{p}" = "{"a" * 40}"' for p in (
        ".qms/policy.yaml", ".qms/signers.yaml", ".qms/allowed_signers",
        ".qms/tsa-roots.pem"))
    text = f"""
[service]
base_url = "https://signer.example/"
state_dir = "{tmp_path}/state"
secret_key_file = "{tmp_path}/secret"

[forgejo]
url = "https://forgejo.example"
internal_url = "http://forgejo:3000"
bot_user = "qms-bot"
token_file = "{tmp_path}/token"
webhook_secret_file = "{tmp_path}/hook"
oauth2_client_id = "abc"
oauth2_client_secret_file = "{tmp_path}/oauth"

[[repo]]
full_name = "org/qms"
genesis_commit = "{"b" * 40}"

[repo.genesis_blobs]
{blobs}

[notify]
smtp_host = "mail"
qa = ["qa@example.org"]

[timing]
pr_sweep_s = 15
"""
    for old, new in override.items():
        text = text.replace(old, new)
    return text


def test_the_configuration_is_read(tmp_path):
    cfg = config_mod.parse(_config_text(tmp_path))
    assert cfg.base_url == "https://signer.example"
    assert cfg.secure_cookies
    assert cfg.bot_token == "token-value"
    assert cfg.repo("org", "qms").branch == "main"
    assert (cfg.pr_sweep_s, cfg.main_check_s, cfg.session_minutes) == (
        15, 900, 30)
    assert cfg.notify.qa == ["qa@example.org"]


@pytest.mark.parametrize("old,new,message", [
    ('full_name = "org/qms"', 'full_name = "qms"', "is not owner/name"),
    ('"{tmp}/token"', '"/nonexistent/token"', "cannot read"),
    ("pr_sweep_s = 15", "pr_sweep_s = 0", "must be a positive integer"),
    ('oauth2_client_id = "abc"', "", "needs oauth2_client_id"),
])
def test_configuration_errors_are_clear(tmp_path, old, new, message):
    old = old.replace("{tmp}", str(tmp_path))
    with pytest.raises(config_mod.ConfigError, match=message):
        config_mod.parse(_config_text(tmp_path, **{old: new}))


SAML_CONFIG = """
[auth]
enabled = ["saml"]

[auth.saml]
sp_entity_id = "qms-signer-saml"
idp_entity_id = "https://login.example.edu/idp"
idp_metadata_url = "https://login.example.edu/idp/metadata"
require_authn_context = "urn:example:mfa"
"""


def test_the_saml_settings_are_read(tmp_path):
    cfg = config_mod.parse(_config_text(tmp_path) + SAML_CONFIG)
    saml = cfg.auth.saml
    assert (saml.sp_entity_id, saml.idp_entity_id) == (
        "qms-signer-saml", "https://login.example.edu/idp")
    assert saml.subject_attribute is None  # the persistent NameID
    assert saml.require_authn_context == ["urn:example:mfa"]
    with pytest.raises(config_mod.ConfigError, match="needs idp_entity_id"):
        config_mod.parse(_config_text(tmp_path) + SAML_CONFIG.replace(
            'idp_entity_id = "https://login.example.edu/idp"', ""))
    with pytest.raises(config_mod.ConfigError, match="needs \\[auth.saml\\]"):
        config_mod.parse(_config_text(tmp_path) + SAML_CONFIG.split(
            "[auth.saml]")[0])


def test_genesis_pins_must_name_the_four_files(tmp_path):
    text = _config_text(tmp_path, **{'".qms/tsa-roots.pem"': '".qms/x"'})
    with pytest.raises(config_mod.ConfigError, match="genesis_blobs"):
        config_mod.parse(text)


def test_with_no_repositories_yet_it_only_enrols(tmp_path, capsys):
    """Before the genesis record there is no [[repo]] block: the service
    runs for enrolment, and nothing needing a repository is attempted."""
    from qms_signer.cli.signer_main import main
    from qms_signer.service import anchor, audit
    text = _config_text(tmp_path)
    text = text[:text.index("[[repo]]")] + text[text.index("[notify]"):]
    path = tmp_path / "config.toml"
    path.write_text(text)
    cfg = config_mod.parse(text)
    assert cfg.repos == {}
    assert main(["--config", str(path), "check-config"]) == 0
    assert ("repositories: none yet, so nothing can be signed (enrolment "
            "only)") in capsys.readouterr().out
    assert main(["--config", str(path), "audit-report", "--pr", "1",
                 "-o", str(tmp_path / "pack")]) == 2
    assert "no repositories are configured yet" in capsys.readouterr().err
    assert main(["--config", str(path), "export", str(tmp_path / "a")]) == 1
    assert "no repositories are configured yet" in capsys.readouterr().err
    assert not (tmp_path / "a").exists()
    conn = db.connect(cfg.db_path)
    audit.append(conn, "identify", forge_user_id=9, username="bob")
    svc = SimpleNamespace(cfg=cfg, mirrors={})
    assert anchor.run_if_due(svc, conn) is None
    with pytest.raises(anchor.AnchorError, match="nowhere to keep"):
        anchor.make(svc, conn)


# --- what changed -----------------------------------------------------------

def _summary(rows, blob="b1", problems=(), state="pending"):
    return {"state": state, "description": "d", "problems": [],
            "docs": [{"path": "SOP-002.md", "id": "SOP-002", "blob": blob,
                      "rows": rows, "problems": list(problems)}]}


NAMES = {"p-bob": "Bob Jones", "p-alice": "Alice Smith"}.get
EMPTY = [["Author", None, None], ["Approver", None, None]]


def test_the_first_comment_says_so():
    assert what_changed(None, _summary(EMPTY), NAMES) == [
        "First check of this pull request."]


def test_a_new_signature_is_named():
    after = _summary([["Author", None, None], ["Approver", "p-bob", "t"]])
    assert what_changed(_summary(EMPTY), after, NAMES) == [
        "Bob Jones signed SOP-002 as Approver."]


def test_a_changed_document_loses_its_signatures():
    before = _summary([["Author", "p-alice", "t"], ["Approver", "p-bob", "t"]])
    after = _summary(EMPTY, blob="b2")
    assert what_changed(before, after, NAMES) == [
        "SOP-002 changed, so its 2 earlier signatures no longer count."]


def test_problems_appearing_and_being_fixed():
    before = _summary(EMPTY)
    after = _summary(EMPTY, problems=["x"])
    assert what_changed(before, after, NAMES) == [
        "Problems were found in SOP-002."]
    assert what_changed(after, before, NAMES) == [
        "The problems in SOP-002 are fixed."]


def test_a_marker_round_trips():
    data = _summary(EMPTY)
    fp, back = read_marker("text\n" + marker(data) + "\n")
    assert back == data and len(fp) == 16
    assert read_marker("no marker here") is None


# --- why a person cannot sign a row -----------------------------------------

def _config(registry=None):
    return SimpleNamespace(policy=parse_policy(dump_yaml(POLICY)),
                           registry=parse_registry(dump_yaml(
                               registry or REGISTRY)))


def _cand(person_id, role):
    return Candidate(f"sig/{person_id}/{role}", role, person_id, NOW)


def _why(person_id, role, kind="sop", mine=(), offered=(), registry=None):
    cfg = _config(registry)
    person = cfg.registry.people.get(person_id)
    return why_not(person, role, kind, list(mine), set(offered), cfg, NOW)


def test_the_holder_of_a_role_can_sign():
    assert _why("p-bob", "Approver") is None


def test_reasons_a_row_cannot_be_signed():
    assert _why("p-nobody", "Approver") == "You are not in the signer registry"
    assert _why("p-dave", "Approver", kind="qm") == (
        "You do not hold the Approver role for qm documents")
    assert _why("p-bob", "Approver", mine=[_cand("p-bob", "Approver")]) == (
        "You already signed as Approver on this document")
    assert _why("p-bob", "Approver", offered={"Approver"}).startswith(
        "You can sign only one Approver row")


def test_separation_of_duties_reason():
    reg = registry_with({"p-carol": {"roles": [
        {"role": "QA Representative", "kinds": ["sop"]},
        {"role": "Author", "kinds": ["sop"]}]}})
    assert _why("p-carol", "QA Representative",
                mine=[_cand("p-carol", "Author")], registry=reg) == (
        "You signed as Author, so you cannot also sign as QA Representative")


def test_rights_out_of_force_or_revoked():
    later = (NOW + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    reg = registry_with({"p-bob": {"valid_from": later}})
    assert _why("p-bob", "Approver", registry=reg) == (
        "Your signing rights are not in force at present")
    reg = dict(REGISTRY, revoked=[{"id": "p-bob",
                                   "since": "2026-10-01T00:00:00Z",
                                   "reason": "lost laptop"}])
    assert _why("p-bob", "Approver", registry=reg) == (
        "Your signing rights are revoked")


# --- alerts -----------------------------------------------------------------

class _Notifier:
    def __init__(self):
        self.sent = []

    def send(self, to, subject, body):
        self.sent.append((to, subject, body))


def test_alerts_are_sent_once_per_change(tmp_path):
    conn = db.connect(tmp_path / "db.sqlite")
    n = _Notifier()
    assert alert(conn, n, "org/qms", "branch", [], ["qa"]) is None
    assert alert(conn, n, "org/qms", "branch", ["A"], ["qa"]) == "problems"
    assert alert(conn, n, "org/qms", "branch", ["A"], ["qa"]) is None
    assert alert(conn, n, "org/qms", "branch", ["A", "B"], ["qa"]) == \
        "problems"
    assert alert(conn, n, "org/qms", "branch", [], ["qa"]) == "fixed"
    assert [s for _, s, _ in n.sent] == [
        "qms-signer: problems found in org/qms",
        "qms-signer: problems found in org/qms",
        "qms-signer: problems fixed in org/qms"]
    assert "- A\n- B" in n.sent[2][2]


def test_a_failed_send_is_tried_again(tmp_path):
    conn = db.connect(tmp_path / "db.sqlite")

    class Broken:
        def send(self, *a):
            raise OSError("mail server down")

    with pytest.raises(OSError):
        alert(conn, Broken(), "org/qms", "branch", ["A"], ["qa"])
    n = _Notifier()
    assert alert(conn, n, "org/qms", "branch", ["A"], ["qa"]) == "problems"


# --- lockout and intents ----------------------------------------------------

def test_failures_outside_the_window_do_not_count(tmp_path):
    from qms_signer.service.auth import base
    from qms_signer.service.config import Auth
    conn = db.connect(tmp_path / "db.sqlite")
    cfg = Auth()
    for _ in range(4):
        assert not base.record_failure(conn, cfg, 9, "bob", "wrong")
    conn.execute("UPDATE failures SET time = time - 3600")
    assert not base.record_failure(conn, cfg, 9, "bob", "wrong")
    for _ in range(3):
        base.record_failure(conn, cfg, 9, "bob", "wrong")
    assert base.record_failure(conn, cfg, 9, "bob", "wrong")
    assert base.locked_until(conn, 9)
    assert base.locked_until(conn, 10) is None
    assert not base.unlock(conn, "carol", by="qa")
    assert base.unlock(conn, "bob", by="qa")
    assert base.locked_until(conn, 9) is None


def test_an_intent_moves_one_way_only(tmp_path):
    from qms_signer.service import intents
    conn = db.connect(tmp_path / "db.sqlite")
    conn.execute("INSERT INTO intents (id, forge_user_id, record, created, "
                 "expires, state) VALUES ('i1', 9, '{}', 0, 1e12, 'new')")
    assert not intents.claim(conn, "i1")  # not authenticated yet
    assert intents.authenticated(conn, "i1", {"method": "forgejo"})
    assert not intents.authenticated(conn, "i1", {"method": "forgejo"})
    assert intents.claim(conn, "i1")
    assert not intents.claim(conn, "i1")  # used once only
    intents.finish(conn, "i1", True, {"rows": []})
    assert intents.load(conn, "i1").state == "applied"


# --- the commands -----------------------------------------------------------

def test_audit_verify_and_unlock_commands(tmp_path, capsys):
    from qms_signer.cli.signer_main import main
    from qms_signer.service import audit
    from qms_signer.service.auth import base
    from qms_signer.service.config import Auth
    path = tmp_path / "config.toml"
    path.write_text(_config_text(tmp_path))
    cfg = config_mod.load(path)
    cfg.state_dir.mkdir(parents=True)
    conn = db.connect(cfg.db_path)
    audit.append(conn, "identify", forge_user_id=9, username="bob")
    assert main(["--config", str(path), "audit-verify"]) == 0
    assert "1 entries; last hash" in capsys.readouterr().out
    assert main(["--config", str(path), "unlock", "bob"]) == 1
    for _ in range(5):
        base.record_failure(conn, Auth(), 9, "bob", "wrong")
    assert main(["--config", str(path), "unlock", "bob"]) == 0
    conn.execute("UPDATE audit SET event = 'lockout' WHERE id = 1")
    assert main(["--config", str(path), "audit-verify"]) == 1
    assert "entry 1 has been changed" in capsys.readouterr().out


def test_export_names_the_repositories_it_can_archive(tmp_path, capsys):
    from qms_signer.cli.signer_main import main
    path = tmp_path / "config.toml"
    path.write_text(_config_text(tmp_path))
    assert main(["--config", str(path), "export", str(tmp_path / "a"),
                 "--repo", "org/other"]) == 1
    assert ("org/other: not a repository qms-signer looks after (it looks "
            "after org/qms)") in capsys.readouterr().err


def test_the_example_configuration_is_valid(tmp_path):
    from pathlib import Path
    example = Path(__file__).parents[2] / "deploy/config.example.toml"
    text = example.read_text().replace("/etc/qms-signer/", f"{tmp_path}/")
    for name in ("secret-key", "forgejo-bot-token", "webhook-secret",
                 "forgejo-oauth2-secret", "oidc-client-secret",
                 "forgejo-audit-token"):
        (tmp_path / name).write_text("value\n")
    cfg = config_mod.parse(text)
    assert cfg.auth.enabled == ["oidc"] and cfg.auth.oidc.client_id
    assert (cfg.anchor.interval_days, cfg.anchor.only_with_activity) == (
        1, True)
    assert (cfg.forgejo_audit.interval_days, cfg.forgejo_audit.token) == (
        7, "value")
    assert (cfg.backup.interval_days, cfg.backup.keep) == (1, 14)
    # The [[repo]] block, commented out until the genesis record, is valid
    # once uncommented.
    assert cfg.repos == {}
    start = text.index("# [[repo]]")
    end = text.index("\n\n", text.index("# [repo.genesis_blobs]"))
    block = "\n".join(line.removeprefix("# ").removeprefix("#")
                      for line in text[start:end].splitlines())
    cfg = config_mod.parse(text[:start] + block + text[end:])
    assert cfg.repo("institute", "qms").pins.genesis_commit == "0" * 40
