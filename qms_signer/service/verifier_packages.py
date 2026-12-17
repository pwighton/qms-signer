"""The package files the archived verifier needs to check SAML logins.

The verifier in an archive (export.py) is source code that runs with plain
Python, except for one check: a SAML login's reply is checked with the
pysaml2 library (core/samlreply.py), and pysaml2 needs other packages, two
of them compiled.  So that an auditor needs nothing from the internet, the
archive carries the package files (wheels) for pysaml2 and everything it
needs, at exactly the versions the service ran, for Linux on x86-64 and
ARM, with a `requirements.txt` that lists each file's SHA-256:

    python3 -m venv /tmp/qms-venv
    /tmp/qms-venv/bin/pip install --no-index --require-hashes \\
        --find-links software/packages -r software/packages/requirements.txt

`qms-signer verifier-packages FOLDER` downloads them, once per
installation or upgrade; `qms-signer export --packages FOLDER` copies them
into each archive.  The wheels suit one minor version of Python, the one
the service runs, which the archive's VERIFY.md states.
"""

import hashlib
import importlib.metadata
import re
import subprocess
import sys
from pathlib import Path

from ..core.errors import QmsError

ROOT = "pysaml2"
ARCHITECTURES = ("x86_64", "aarch64")
# Oldest first: pip takes the best wheel that suits any of these.
_PLATFORMS = ("manylinux2014_{a}", "manylinux_2_17_{a}", "manylinux_2_28_{a}")
REQUIREMENTS = "requirements.txt"
PYTHON = f"{sys.version_info.major}.{sys.version_info.minor}"


class PackagesError(QmsError):
    """The package files could not be made or are not usable."""


def pinned():
    """`name==version` for pysaml2 and every package it needs, as
    installed here."""
    seen = {}

    def walk(name):
        try:
            dist = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            return  # an optional requirement that is not installed
        key = re.sub(r"[-_.]+", "-", dist.metadata["Name"]).lower()
        if key in seen:
            return
        seen[key] = dist.version
        for req in dist.requires or []:
            if "extra ==" in req:
                continue
            walk(re.split(r"[\s;<>=!~\[(]", req, maxsplit=1)[0])

    walk(ROOT)
    if ROOT not in seen:
        raise PackagesError("pysaml2 is not installed here, so its package "
                            "files cannot be listed")
    return [f"{name}=={version}" for name, version in sorted(seen.items())]


def write_requirements(folder):
    """Writes requirements.txt for the wheels in a folder: each package at
    its version, with the SHA-256 of every file that provides it."""
    folder = Path(folder)
    hashes = {}
    for wheel in sorted(folder.glob("*.whl")):
        name, version = wheel.name.split("-")[:2]
        key = (re.sub(r"[-_.]+", "-", name).lower(), version)
        hashes.setdefault(key, []).append(
            hashlib.sha256(wheel.read_bytes()).hexdigest())
    lines = [f"# For Python {PYTHON} on Linux (x86-64 and ARM).  Install "
             "with:", "#   pip install --no-index --require-hashes "
             "--find-links . -r requirements.txt"]
    for (name, version), digests in sorted(hashes.items()):
        lines.append(f"{name}=={version} " + " ".join(
            f"--hash=sha256:{d}" for d in digests))
    (folder / REQUIREMENTS).write_text("\n".join(lines) + "\n")
    return len(hashes)


def download(folder, run=subprocess.run):
    """Downloads the wheels into a folder (made if missing) and writes its
    requirements.txt.  Returns the number of packages."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    wanted = pinned()
    for arch in ARCHITECTURES:
        cmd = [sys.executable, "-m", "pip", "download", "--quiet",
               "--disable-pip-version-check", "--dest", str(folder),
               "--no-deps", "--only-binary=:all:", "--implementation", "cp",
               "--python-version", PYTHON]
        for platform in _PLATFORMS:
            cmd += ["--platform", platform.format(a=arch)]
        proc = run(cmd + wanted, capture_output=True, text=True)
        if proc.returncode != 0:
            raise PackagesError("pip could not download the package files "
                                f"for {arch}: " + proc.stderr.strip()[-500:])
    count = write_requirements(folder)
    if count != len(wanted):
        raise PackagesError(f"{len(wanted)} packages were wanted, but the "
                            f"folder holds {count}")
    return count


def check(folder):
    """Problems with a folder of package files: no requirements.txt, a
    file it lists that is missing or changed, or versions other than the
    ones installed here."""
    folder = Path(folder)
    listing = folder / REQUIREMENTS
    if not listing.is_file():
        return [f"{folder} has no {REQUIREMENTS} (make the folder with "
                "`qms-signer verifier-packages`)"]
    listed = {}
    for line in listing.read_text().splitlines():
        if line and not line.startswith("#"):
            listed[line.split()[0]] = set(re.findall(r"sha256:([0-9a-f]{64})",
                                                     line))
    problems = [f"{p} is not among the package files" for p in pinned()
                if p not in listed]
    present = {hashlib.sha256(w.read_bytes()).hexdigest()
               for w in folder.glob("*.whl")}
    for name, digests in listed.items():
        if not digests <= present:
            problems.append(f"a file of {name} is missing or has changed")
    return problems
