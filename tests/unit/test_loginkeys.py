"""Login-system keys (core/loginkeys.py): a JSON Web Key as PEM, ID tokens
checked with openssl alone, and the confirmation record."""

import hashlib
import subprocess
from datetime import datetime, timezone

import pytest
from joserfc import jwt
from joserfc.jwk import ECKey, OKPKey, RSAKey

from qms_signer.core import loginkeys
from qms_signer.core.errors import FormatError

KEYS = {
    "RS256": lambda: RSAKey.generate_key(2048),
    "RS512": lambda: RSAKey.generate_key(2048),
    "PS256": lambda: RSAKey.generate_key(2048),
    "PS384": lambda: RSAKey.generate_key(3072),
    "ES256": lambda: ECKey.generate_key("P-256"),
    "ES384": lambda: ECKey.generate_key("P-384"),
    "ES512": lambda: ECKey.generate_key("P-521"),
    "EdDSA": lambda: OKPKey.generate_key("Ed25519"),
}
CLAIMS = {"iss": "https://login.test", "sub": "bob", "aud": "qms-signer",
          "nonce": "n" * 64}


def token_and_key(alg):
    key = KEYS[alg]()
    raw = jwt.encode({"alg": alg, "kid": "k1"}, CLAIMS, key,
                     algorithms=[alg])
    der = loginkeys.jwk_to_der(key.as_dict(private=False))
    return raw, loginkeys.pem(der, "PUBLIC KEY"), key


@pytest.mark.parametrize("alg", list(KEYS))
def test_openssl_checks_an_id_token(alg):
    raw, key_pem, _ = token_and_key(alg)
    token = loginkeys.parse_id_token(raw)
    assert (token.key_id, token.algorithm) == ("k1", alg)
    assert token.claims["sub"] == "bob"
    assert loginkeys.verify_id_token(token, key_pem)
    # Another key of the same kind does not verify it.
    _, other, _ = token_and_key(alg)
    assert not loginkeys.verify_id_token(token, other)
    # Nor does another token carrying this one's signature.
    sig = raw.split(".")[2]
    forged = jwt.encode({"alg": alg, "kid": "k1"}, {**CLAIMS, "sub": "eve"},
                        KEYS[alg](), algorithms=[alg])
    swapped = ".".join([*forged.split(".")[:2], sig])
    assert not loginkeys.verify_id_token(loginkeys.parse_id_token(swapped),
                                         key_pem)


def test_the_pem_is_what_openssl_writes():
    for alg in ("RS256", "ES256", "EdDSA"):
        _, key_pem, _ = token_and_key(alg)
        out = subprocess.run(["openssl", "pkey", "-pubin"], input=key_pem,
                             capture_output=True, check=True).stdout
        assert out == key_pem
        der, label = loginkeys.pem_to_der(key_pem)
        assert label == "PUBLIC KEY"
        assert loginkeys.key_sha256(der) == hashlib.sha256(der).hexdigest()


def test_the_algorithm_must_suit_the_key():
    raw, _, _ = token_and_key("ES256")
    _, rsa_pem, _ = token_and_key("RS256")
    assert not loginkeys.verify_id_token(loginkeys.parse_id_token(raw),
                                         rsa_pem)


@pytest.mark.parametrize("raw, error", [
    ("a.b", "three parts"),
    ("e30.e30.", "not accepted"),  # {} has no alg
    ("eyJhbGciOiJub25lIn0.e30.", "not accepted"),  # alg none
    ("eyJhbGciOiJIUzI1NiJ9.e30.AAAA", "not accepted"),  # HS256
    ("!!.e30.AAAA", "base64url"),
])
def test_tokens_that_are_refused(raw, error):
    with pytest.raises(FormatError, match=error):
        loginkeys.parse_id_token(raw)


def test_weak_or_odd_keys_are_refused():
    weak = RSAKey.generate_key(1024, auto_kid=False).as_dict(private=False)
    with pytest.raises(FormatError, match="2048"):
        loginkeys.jwk_to_der(weak)
    with pytest.raises(FormatError, match="unsupported"):
        loginkeys.jwk_to_der({"kty": "oct", "k": "AAAA"})


@pytest.mark.parametrize("claims, ok", [
    ({"aud": "qms-signer"}, True),
    ({"aud": ["qms-signer"]}, True),
    ({"aud": "another"}, False),
    ({"aud": ["qms-signer", "another"]}, False),
    ({"aud": ["qms-signer", "another"], "azp": "qms-signer"}, True),
    ({"aud": "qms-signer", "azp": "another"}, False),
])
def test_the_audience(claims, ok):
    assert loginkeys.audience_ok(claims, "qms-signer") is ok


def record(**changes):
    _, key_pem, _ = token_and_key("ES256")
    der, _ = loginkeys.pem_to_der(key_pem)
    values = dict(method="oidc", issuer="https://login.test", key_id="k1",
                  key_der=der, source="https://login.test/certs",
                  seen_at=datetime(2026, 12, 16, 22, 41, 7,
                                   tzinfo=timezone.utc),
                  reply_sha256="a" * 64, policy_blob="b" * 40,
                  confirmer_version="0.1.0",
                  confirmer_key="SHA256:" + "A" * 43)
    return loginkeys.KeyRecord(**{**values, **changes})


def test_a_record_round_trips_and_names_its_tag():
    rec = record()
    data = loginkeys.format_record(rec)
    assert loginkeys.parse_record(data) == rec
    assert rec.tag == f"loginkey/oidc/{hashlib.sha256(rec.key_der).hexdigest()}"
    assert data.startswith(b"QMS-Login-Key: 1\nMethod: oidc\n")
    assert data.endswith(b"-----END PUBLIC KEY-----\n")
    assert loginkeys.parse_record(loginkeys.format_record(
        record(key_id=None))).key_id is None


def test_a_changed_record_is_refused():
    data = loginkeys.format_record(record())
    other = loginkeys.format_record(record())  # another key
    head = data.partition(b"\n\n")[0]
    with pytest.raises(FormatError, match="Key-SHA256"):
        loginkeys.parse_record(head + b"\n\n" + other.partition(b"\n\n")[2])
    with pytest.raises(FormatError, match="not a login key record"):
        loginkeys.parse_record(data.replace(b"Source: ", b"Sauce: "))
    with pytest.raises(FormatError, match="wrong kind"):
        loginkeys.parse_record(data.replace(b"Method: oidc", b"Method: saml"))
    with pytest.raises(FormatError):
        loginkeys.parse_record(data + b"extra\n")
