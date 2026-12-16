"""The policy file (`.qms/policy.yaml`) and the signer registry
(`.qms/signers.yaml`).

Both are parsed strictly: unknown keys, duplicate keys and wrong types are
errors, because a lenient reading of the registry could let one person pass
for another.
"""

import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timezone

import yaml

from .docparse import CONFIG_IDS, CONFIG_KIND
from .errors import PolicyError
from .tagformat import AUTH_METHODS

_NAME = re.compile(r"[a-z][a-z0-9-]*")
_PERSON_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
_EMAIL = re.compile(r"[^<>\s@]+@[^<>\s@]+")


# --- strict YAML ------------------------------------------------------------

class _StrictLoader(yaml.SafeLoader):
    pass


def _mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise PolicyError(f"duplicate key {key!r} at line "
                              f"{key_node.start_mark.line + 1}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load_yaml(data, what):
    try:
        doc = yaml.load(data, Loader=_StrictLoader)
    except yaml.YAMLError as e:
        raise PolicyError(f"{what}: {e}") from None
    if not isinstance(doc, dict):
        raise PolicyError(f"{what}: not a mapping")
    return doc


def _keys(obj, required, optional, what):
    if not isinstance(obj, dict):
        raise PolicyError(f"{what}: expected a mapping")
    unknown = set(obj) - set(required) - set(optional)
    if unknown:
        raise PolicyError(f"{what}: unknown keys {sorted(unknown)}")
    missing = set(required) - set(obj)
    if missing:
        raise PolicyError(f"{what}: missing keys {sorted(missing)}")


def _str(value, what, pattern=None):
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{what}: expected a non-empty string")
    if pattern and not pattern.fullmatch(value):
        raise PolicyError(f"{what}: {value!r} is not allowed")
    return value


def _list(value, what):
    if not isinstance(value, list):
        raise PolicyError(f"{what}: expected a list")
    return value


def _time(value, what):
    """YAML gives dates and datetimes; strings are accepted as ISO 8601."""
    if value is None:
        return None
    if isinstance(value, datetime):
        t = value
    elif isinstance(value, date):
        t = datetime.combine(value, time())
    elif isinstance(value, str):
        try:
            t = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise PolicyError(f"{what}: not a date or time") from None
    else:
        raise PolicyError(f"{what}: not a date or time")
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc)


# --- policy -----------------------------------------------------------------

@dataclass(frozen=True)
class Role:
    name: str
    slug: str
    meaning: str
    statement: str


@dataclass(frozen=True)
class Kind:
    name: str
    paths: tuple[str, ...]
    id_regex: re.Pattern


def _glob_regex(pattern):
    """`*` matches within one path segment, `**` across segments."""
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


@dataclass(frozen=True)
class LoginSystem:
    """A login system the institute trusts to identify its signers: the
    issuer of the replies, and the name it knows qms-signer by, so that a
    reply made out to another application does not count.  OIDC states
    `issuer` and `client_id`; SAML `entity_id`, `metadata_url` and
    `sp_entity_id`."""
    method: str
    issuer: str  # the OIDC issuer, or the SAML entity ID
    audience: str  # the OIDC client ID, or the service's SAML entity ID
    metadata_url: str | None = None  # SAML only


@dataclass
class Policy:
    kinds: dict[str, Kind]
    roles: dict[str, Role]
    min_roles: dict[str, dict[str, int]]
    separation_of_duties: list[tuple[str, str]]
    one_row_per_person: bool
    methods_allowed: tuple[str, ...]
    max_tsa_skew_s: int
    login_systems: tuple[LoginSystem, ...] = ()
    _globs: dict[str, list[re.Pattern]] = field(default_factory=dict,
                                               repr=False)

    def login_system(self, method, issuer):
        """The login system named for a method and issuer, or None."""
        for ls in self.login_systems:
            if (ls.method, ls.issuer) == (method, issuer):
                return ls
        return None

    def role_by_slug(self, slug):
        for role in self.roles.values():
            if role.slug == slug:
                return role
        return None

    def kind_for_path(self, path):
        """The path's kind, or None if it is not a controlled document."""
        if not self._globs:
            self._globs = {k.name: [_glob_regex(p) for p in k.paths]
                           for k in self.kinds.values()}
        hits = [name for name, globs in self._globs.items()
                if any(g.fullmatch(path) for g in globs)]
        if len(hits) > 1:
            raise PolicyError(f"{path} matches more than one kind: {hits}")
        return hits[0] if hits else None

    def doc_id_allowed(self, kind, doc_id):
        if kind == CONFIG_KIND:
            return doc_id in CONFIG_IDS
        return bool(self.kinds[kind].id_regex.fullmatch(doc_id))

    def required_counts(self, kind):
        return dict(self.min_roles.get(kind, {}))

    def conflicts(self, role_a, role_b):
        """True if one person may not fill both roles on one document."""
        return ((role_a, role_b) in self.separation_of_duties
                or (role_b, role_a) in self.separation_of_duties)


def parse_policy(data):
    doc = load_yaml(data, "policy.yaml")
    _keys(doc, ["version", "kinds", "roles", "min_roles"],
          ["separation_of_duties", "one_row_per_person", "methods_allowed",
           "max_tsa_skew_s", "login_systems"], "policy.yaml")
    if doc["version"] != 1:
        raise PolicyError("policy.yaml: unsupported version")

    kinds = {}
    if not isinstance(doc["kinds"], dict) or not doc["kinds"]:
        raise PolicyError("policy.yaml: kinds must be a non-empty mapping")
    for name, spec in doc["kinds"].items():
        _str(name, "kind name", _NAME)
        if name == CONFIG_KIND:
            raise PolicyError(f"policy.yaml: kind {CONFIG_KIND} is built in")
        _keys(spec, ["paths", "id_regex"], [], f"kinds.{name}")
        paths = tuple(_str(p, f"kinds.{name}.paths")
                      for p in _list(spec["paths"], f"kinds.{name}.paths"))
        if not paths:
            raise PolicyError(f"kinds.{name}: no paths")
        try:
            regex = re.compile(_str(spec["id_regex"], f"kinds.{name}.id_regex"))
        except re.error as e:
            raise PolicyError(f"kinds.{name}.id_regex: {e}") from None
        kinds[name] = Kind(name, paths, regex)

    roles = {}
    slugs = set()
    for i, spec in enumerate(_list(doc["roles"], "roles")):
        _keys(spec, ["name", "slug", "meaning", "statement"], [],
              f"roles[{i}]")
        role = Role(_str(spec["name"], f"roles[{i}].name"),
                    _str(spec["slug"], f"roles[{i}].slug", _NAME),
                    _str(spec["meaning"], f"roles[{i}].meaning"),
                    _str(spec["statement"], f"roles[{i}].statement"))
        if role.name in roles or role.slug in slugs:
            raise PolicyError(f"roles: {role.name} or {role.slug} repeated")
        roles[role.name] = role
        slugs.add(role.slug)
    if not roles:
        raise PolicyError("policy.yaml: no roles")

    min_roles = {}
    if not isinstance(doc["min_roles"], dict):
        raise PolicyError("policy.yaml: min_roles must be a mapping")
    for kind, counts in doc["min_roles"].items():
        if kind != CONFIG_KIND and kind not in kinds:
            raise PolicyError(f"min_roles: unknown kind {kind!r}")
        if not isinstance(counts, dict):
            raise PolicyError(f"min_roles.{kind}: expected a mapping")
        for role, n in counts.items():
            if role not in roles:
                raise PolicyError(f"min_roles.{kind}: unknown role {role!r}")
            if not isinstance(n, int) or isinstance(n, bool) or n < 1:
                raise PolicyError(f"min_roles.{kind}.{role}: must be >= 1")
        min_roles[kind] = dict(counts)
    if not min_roles.get(CONFIG_KIND):
        # Nobody could approve the next change to the configuration.
        raise PolicyError(f"min_roles.{CONFIG_KIND} must name at least one "
                          "role")

    separation = []
    for i, pair in enumerate(_list(doc.get("separation_of_duties", []),
                                   "separation_of_duties")):
        if (not isinstance(pair, list) or len(pair) != 2
                or any(r not in roles for r in pair) or pair[0] == pair[1]):
            raise PolicyError(f"separation_of_duties[{i}]: expected two "
                              "different roles")
        separation.append((pair[0], pair[1]))

    one_row = doc.get("one_row_per_person", False)
    if not isinstance(one_row, bool):
        raise PolicyError("one_row_per_person: expected true or false")
    methods = tuple(_list(doc.get("methods_allowed", list(AUTH_METHODS)),
                          "methods_allowed"))
    if not methods or any(m not in AUTH_METHODS for m in methods):
        raise PolicyError(f"methods_allowed: choose from {AUTH_METHODS}")
    skew = doc.get("max_tsa_skew_s", 120)
    if not isinstance(skew, int) or isinstance(skew, bool) or skew < 1:
        raise PolicyError("max_tsa_skew_s: expected a positive integer")

    return Policy(kinds, roles, min_roles, separation, one_row, methods, skew,
                  _login_systems(doc.get("login_systems", [])))


_LOGIN_KEYS = {"oidc": ("issuer", "client_id"),
               "saml": ("entity_id", "metadata_url", "sp_entity_id")}
_HTTP_URL = re.compile(r"https?://[^\s/]+(/\S*)?")


def _login_systems(specs):
    found = []
    for i, spec in enumerate(_list(specs, "login_systems")):
        what = f"login_systems[{i}]"
        method = spec.get("method") if isinstance(spec, dict) else None
        if method not in _LOGIN_KEYS:
            raise PolicyError(f"{what}.method: choose from "
                              f"{tuple(_LOGIN_KEYS)}")
        _keys(spec, ["method", *_LOGIN_KEYS[method]], [], what)
        values = {k: _str(spec[k], f"{what}.{k}") for k in _LOGIN_KEYS[method]}
        if method == "oidc":
            _str(values["issuer"], f"{what}.issuer", _HTTP_URL)
            ls = LoginSystem("oidc", values["issuer"].rstrip("/"),
                             values["client_id"])
        else:
            _str(values["metadata_url"], f"{what}.metadata_url", _HTTP_URL)
            ls = LoginSystem("saml", values["entity_id"],
                             values["sp_entity_id"], values["metadata_url"])
        if any((ls.method, ls.issuer) == (o.method, o.issuer) for o in found):
            raise PolicyError(f"{what}: {ls.issuer} is named twice for "
                              f"{method}")
        found.append(ls)
    return tuple(found)


# --- signer registry --------------------------------------------------------

@dataclass(frozen=True)
class Person:
    id: str
    legal_name: str
    email: str
    forge_user_id: int
    forge_username: str
    identities: tuple[tuple[tuple[str, str], ...], ...]
    roles: dict[str, frozenset]
    training_ref: str | None
    credentials_ref: str | None
    valid_from: datetime
    valid_until: datetime | None

    def valid_at(self, t):
        return self.valid_from <= t and (self.valid_until is None
                                         or t < self.valid_until)

    def holds(self, role, kind):
        return kind in self.roles.get(role, frozenset())


@dataclass(frozen=True)
class Revocation:
    """A period when a person's credentials were misused.  A person may
    have several; one without `until` is still in force."""
    person_id: str
    since: datetime
    until: datetime | None
    reason: str

    def covers(self, t):
        return self.since <= t and (self.until is None or t < self.until)


@dataclass
class Registry:
    people: dict[str, Person]
    revoked: list[Revocation]

    def revocation(self, person_id, t):
        """The revocation that covers this person at time t, if any."""
        for r in self.revoked:
            if r.person_id == person_id and r.covers(t):
                return r
        return None

    def check_against(self, policy):
        """Errors that make this registry unusable with this policy."""
        errors = []
        known = set(policy.kinds) | {CONFIG_KIND}
        for p in self.people.values():
            for role, kinds in p.roles.items():
                if role not in policy.roles:
                    errors.append(f"{p.id}: unknown role {role!r}")
                for k in sorted(kinds - known):
                    errors.append(f"{p.id}: kind {k!r} is not in the policy")
        return errors


_IDENTITY_FIELDS = {
    "oidc": (["iss", "sub"], []),
    "saml": (["issuer"], ["nameid", "attribute", "value"]),
}


def _identity(spec, what):
    if not isinstance(spec, dict) or spec.get("method") not in _IDENTITY_FIELDS:
        raise PolicyError(f"{what}: method must be oidc or saml")
    required, optional = _IDENTITY_FIELDS[spec["method"]]
    _keys(spec, ["method", *required], optional, what)
    if spec["method"] == "saml":
        by_nameid = "nameid" in spec
        by_attr = "attribute" in spec or "value" in spec
        if by_nameid == by_attr or (by_attr and not ("attribute" in spec
                                                     and "value" in spec)):
            raise PolicyError(f"{what}: give either nameid, or attribute "
                              "and value")
    return tuple(sorted((k, _str(str(v), f"{what}.{k}"))
                        for k, v in spec.items()))


def parse_registry(data):
    doc = load_yaml(data, "signers.yaml")
    _keys(doc, ["version", "people"], ["revoked"], "signers.yaml")
    if doc["version"] != 1:
        raise PolicyError("signers.yaml: unsupported version")
    people = {}
    forge_ids = {}
    identities = {}
    for i, spec in enumerate(_list(doc["people"], "people")):
        what = f"people[{i}]"
        _keys(spec, ["id", "legal_name", "email", "forge", "roles",
                     "valid_from"],
              ["identities", "training_ref", "credentials_ref",
               "valid_until"], what)
        pid = _str(spec["id"], f"{what}.id", _PERSON_ID)
        if pid in people:
            raise PolicyError(f"{what}: id {pid} repeated")
        _keys(spec["forge"], ["user_id", "username"], [], f"{what}.forge")
        uid = spec["forge"]["user_id"]
        if not isinstance(uid, int) or isinstance(uid, bool) or uid < 1:
            raise PolicyError(f"{what}.forge.user_id: expected an integer")
        if uid in forge_ids:
            raise PolicyError(f"{what}: forge user {uid} is also "
                              f"{forge_ids[uid]}")
        forge_ids[uid] = pid
        ids = []
        for j, ident in enumerate(_list(spec.get("identities", []),
                                        f"{what}.identities")):
            key = _identity(ident, f"{what}.identities[{j}]")
            if key in identities:
                raise PolicyError(f"{what}: identity also belongs to "
                                  f"{identities[key]}")
            identities[key] = pid
            ids.append(key)
        roles = {}
        for j, grant in enumerate(_list(spec["roles"], f"{what}.roles")):
            _keys(grant, ["role", "kinds"], [], f"{what}.roles[{j}]")
            role = _str(grant["role"], f"{what}.roles[{j}].role")
            kinds = [_str(k, f"{what}.roles[{j}].kinds", _NAME)
                     for k in _list(grant["kinds"], f"{what}.roles[{j}].kinds")]
            if role in roles:
                raise PolicyError(f"{what}: role {role} granted twice")
            roles[role] = frozenset(kinds)
        valid_from = _time(spec["valid_from"], f"{what}.valid_from")
        valid_until = _time(spec.get("valid_until"), f"{what}.valid_until")
        legal_name = _str(spec["legal_name"], f"{what}.legal_name")
        if "|" in legal_name:
            # The name is written into an Approvals table cell.
            raise PolicyError(f"{what}.legal_name may not contain '|'")
        people[pid] = Person(
            id=pid,
            legal_name=legal_name,
            email=_str(spec["email"], f"{what}.email", _EMAIL),
            forge_user_id=uid,
            forge_username=_str(spec["forge"]["username"],
                                f"{what}.forge.username"),
            identities=tuple(ids),
            roles=roles,
            training_ref=spec.get("training_ref"),
            credentials_ref=spec.get("credentials_ref"),
            valid_from=valid_from,
            valid_until=valid_until,
        )
    revoked = []
    for i, spec in enumerate(_list(doc.get("revoked", []), "revoked")):
        what = f"revoked[{i}]"
        _keys(spec, ["id", "since", "reason"], ["until"], what)
        since = _time(spec["since"], f"{what}.since")
        until = _time(spec.get("until"), f"{what}.until")
        if until is not None and until <= since:
            raise PolicyError(f"{what}: until must be after since")
        revoked.append(Revocation(_str(spec["id"], f"{what}.id"), since,
                                  until, _str(spec["reason"],
                                              f"{what}.reason")))
    return Registry(people, revoked)


# --- matching an authentication to a person --------------------------------

def parse_auth_subject(method, subject):
    """`iss=...; sub=...` and the like, as an identity key."""
    if method == "forgejo":
        m = re.fullmatch(r"user_id=([0-9]+)", subject)
        if not m:
            raise PolicyError("Auth-Subject for forgejo must be user_id=<n>")
        return int(m[1])
    pairs = []
    for part in subject.split("; "):
        k, sep, v = part.partition("=")
        if not sep or not k or not v:
            raise PolicyError(f"Auth-Subject is malformed: {subject!r}")
        pairs.append((k, v))
    return tuple(sorted([("method", method), *pairs]))


def auth_subject_matches(person, method, subject):
    key = parse_auth_subject(method, subject)
    if method == "forgejo":
        return key == person.forge_user_id
    return key in person.identities
