"""The demo people.  The Keycloak IDs are fixed in keycloak/realm-demo.json
too, so the signer registry can name them before anyone logs in."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DemoPerson:
    username: str
    legal_name: str
    keycloak_id: str
    roles: list = field(default_factory=list)  # (role, [kinds])

    @property
    def person_id(self):
        return f"p-{self.username}"

    @property
    def email(self):
        return f"{self.username}@demo.localhost"


PEOPLE = [
    DemoPerson("alice", "Alice Smith", "0a11ce00-0000-4000-8000-000000000001",
               [("Author", ["qm", "sop", "wi"])]),
    DemoPerson("bob", "Bob Jones", "0b0b0000-0000-4000-8000-000000000002",
               [("Approver", ["qm", "sop", "wi"])]),
    DemoPerson("carol", "Carol Diaz", "0ca201e0-0000-4000-8000-000000000003",
               [("QA Representative", ["qm", "sop", "wi", "qms-config"])]),
    DemoPerson("dave", "Dave Lee", "0da7e000-0000-4000-8000-000000000004",
               [("Approver", ["sop"])]),
    DemoPerson("mallory", "Mallory Grey",
               "0bad0000-0000-4000-8000-000000000005", []),
]

BOT = "qms-bot"
# Reads Forgejo's settings for the weekly check (forgejo-audit): an admin
# of the QMS repository only, with a read-only token.
AUDITOR = "qms-auditor"
# The account the confirmer of login-system keys pushes as, and its
# repository, which the forge's administrator looks after.
CONFIRMER = "qms-confirmer"
CONFIRM_REPO = "qms-confirm"
ORG = "demo-institute"
REPO = "obs-qms"
# Teams with write access.  Only qa may merge (the merge allowlist).
TEAMS = {"writers": ["alice", "bob", "dave", "mallory"], "qa": ["carol"],
         "bots": [BOT]}
