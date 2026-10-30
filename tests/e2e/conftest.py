"""Shared set-up for the end-to-end tests."""

import time

import httpx
import pytest

from tests.support.demo_env import MODE, SIGNER


@pytest.fixture(scope="session", autouse=True)
def signer_is_up():
    """The signing service starts a moment after the setup step finishes;
    wait for it rather than fail the first test."""
    if not MODE:
        return
    end = time.time() + 120
    while True:
        try:
            httpx.get(f"{SIGNER}/healthz", timeout=5)
            return
        except httpx.TransportError:
            if time.time() > end:
                pytest.fail(f"the signing service at {SIGNER} is not up")
            time.sleep(1)
