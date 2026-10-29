"""The evidence store (design plan, Step 4 and *Re-authentication methods*):
the identity provider's signed reply to each forced login, kept on the
service's server with what is needed to check it later.

For OIDC that is the raw ID token, with the provider's keys (JWKS) as
fetched at that moment: providers rotate their keys, and without the stored
keys the token could not be checked later.  Each file is named by the
SHA-256 of the raw reply, which is what the signature record's
`Auth-Evidence` line states, so a record leads straight to its evidence.
Files are written once and never changed.
"""

import hashlib
import json
import os
from datetime import datetime, timezone


def digest(raw):
    return hashlib.sha256(raw.encode() if isinstance(raw, str)
                          else raw).hexdigest()


def path_for(state_dir, method, hexdigest):
    return state_dir / "evidence" / method / f"{hexdigest}.json"


def save(state_dir, method, raw, **context):
    """Stores one reply; returns the hex SHA-256 that names it."""
    hexdigest = digest(raw)
    path = path_for(state_dir, method, hexdigest)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {"method": method, "reply": raw,
              "stored": datetime.now(timezone.utc).strftime(
                  "%Y-%m-%dT%H:%M:%SZ"), **context}
    data = json.dumps(record, indent=2, sort_keys=True).encode()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return hexdigest  # the same reply again: already kept
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return hexdigest


def load(state_dir, method, hexdigest):
    return json.loads(path_for(state_dir, method, hexdigest).read_text())
