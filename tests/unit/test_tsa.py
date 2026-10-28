import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from qms_signer.core import tsa
from qms_signer.core.errors import ToolError

DATA = b"the bytes of a signature tag\n"


@pytest.fixture(scope="module")
def token(local_tsa):
    return tsa.request_token(local_tsa.url, DATA)


def test_token_info(token):
    info = tsa.token_info(token)
    assert info.hash_algorithm == "sha256"
    assert abs(datetime.now(timezone.utc) - info.gen_time) < timedelta(
        minutes=1)


def test_verify_at_gen_time(token, local_tsa):
    at = tsa.token_info(token).gen_time
    assert tsa.verify_token(token, DATA, local_tsa.root_pem, at).ok


def test_attime_after_the_tsa_certificate_expires(token, local_tsa):
    # The demo TSA certificate lasts five years; a check at a later time
    # fails, which is why the verifier always passes genTime.
    later = tsa.token_info(token).gen_time + timedelta(days=6 * 365)
    assert not tsa.verify_token(token, DATA, local_tsa.root_pem, later).ok


def test_a_token_over_different_bytes(token, local_tsa):
    at = tsa.token_info(token).gen_time
    assert not tsa.verify_token(token, DATA + b"x", local_tsa.root_pem, at).ok


def test_an_untrusted_root(token, tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-keyout",
                    str(tmp_path / "k.pem"), "-subj", "/CN=Other",
                    "-days", "30", "-out", str(tmp_path / "r.pem")],
                   check=True, capture_output=True)
    at = tsa.token_info(token).gen_time
    assert not tsa.verify_token(token, DATA, (tmp_path / "r.pem").read_bytes(),
                                at).ok


def test_garbage_is_not_a_token():
    with pytest.raises(ToolError):
        tsa.token_info(b"not a token")
