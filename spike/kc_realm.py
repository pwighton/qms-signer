"""Phase 0: create a throwaway Keycloak realm for the spike checks.

Usage: kc_realm.py <keycloak internal base URL> <admin user> <admin password>

Creates realm "demo" with users alice and bob (fixed IDs), the OIDC client
qms-signer-oidc, the OIDC client forgejo, and the SAML client
qms-signer-saml with a kc_user_id attribute mapper.  Deletes any existing
"demo" realm first.
"""

import sys

import requests

SIGNER = "http://localhost:8000"
FORGEJO = "http://localhost:3000"

USERS = {
    "alice": "0a11ce00-0000-4000-8000-000000000001",
    "bob": "0b0b0000-0000-4000-8000-000000000002",
}


def realm_rep():
    users = [
        {
            "id": uid,
            "username": name,
            "email": f"{name}@demo.localhost",
            "emailVerified": True,
            "firstName": name.capitalize(),
            "lastName": "Demo",
            "enabled": True,
            "credentials": [
                {"type": "password", "value": f"{name}-demo",
                 "temporary": False}
            ],
        }
        for name, uid in USERS.items()
    ]
    clients = [
        {
            "clientId": "qms-signer-oidc",
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": "qms-signer-oidc-secret",
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "redirectUris": [f"{SIGNER}/auth/oidc/callback"],
            "attributes": {"pkce.code.challenge.method": "S256"},
        },
        {
            "clientId": "forgejo",
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": "forgejo-secret",
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "redirectUris": [f"{FORGEJO}/user/oauth2/keycloak/callback"],
        },
        {
            "clientId": f"{SIGNER}/auth/saml/metadata",
            "name": "qms-signer-saml",
            "protocol": "saml",
            "redirectUris": [f"{SIGNER}/auth/saml/acs"],
            "attributes": {
                "saml.assertion.signature": "true",
                "saml.server.signature": "true",
                "saml.client.signature": "false",
                "saml.authnstatement": "true",
                "saml_assertion_consumer_url_post":
                    f"{SIGNER}/auth/saml/acs",
                "saml_name_id_format": "persistent",
            },
            "protocolMappers": [
                {
                    "name": "kc_user_id",
                    "protocol": "saml",
                    "protocolMapper": "saml-user-property-mapper",
                    "config": {
                        "user.attribute": "id",
                        "attribute.name": "kc_user_id",
                        "attribute.nameformat": "Basic",
                    },
                }
            ],
        },
    ]
    return {
        "realm": "demo",
        "enabled": True,
        "sslRequired": "none",
        "bruteForceProtected": True,
        "failureFactor": 5,
        "eventsEnabled": True,
        "eventsListeners": ["jboss-logging", "email"],
        "smtpServer": {
            "host": "127.0.0.1",
            "port": "1025",
            "from": "keycloak@demo.localhost",
        },
        "users": users,
        "clients": clients,
    }


def main():
    base, user, password = sys.argv[1:4]
    tok = requests.post(
        f"{base}/realms/master/protocol/openid-connect/token",
        data={"grant_type": "password", "client_id": "admin-cli",
              "username": user, "password": password},
        timeout=10,
    )
    tok.raise_for_status()
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {tok.json()['access_token']}"
    s.delete(f"{base}/admin/realms/demo", timeout=30)
    r = s.post(f"{base}/admin/realms", json=realm_rep(), timeout=60)
    print("create realm:", r.status_code, r.text[:300])
    r.raise_for_status()
    for name, uid in USERS.items():
        got = s.get(f"{base}/admin/realms/demo/users",
                    params={"username": name, "exact": "true"},
                    timeout=10).json()
        ok = got and got[0]["id"] == uid
        print(f"{'PASS' if ok else 'FAIL'}  fixed ID kept for {name}:",
              got[0]["id"] if got else None)


if __name__ == "__main__":
    main()
