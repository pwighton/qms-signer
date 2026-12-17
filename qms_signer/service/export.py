"""The archive export (design plan, *Tools for audits*): one folder that
holds the controlled documents, every signature and the evidence behind
them, and can be checked without Forgejo or qms-signer running.

`qms-signer export FOLDER` writes `qms-archive-<date>-<time>/`:
- `repos/<owner>__<name>/`: `repo.bundle`, a mirror of the repository
  with every branch, tag and pull request (`refs/pull/*`, which keeps each
  pull request's commits after a squash merge); the controlled documents
  on `main` as plain files, with their images and the `.qms/` files; the
  signature report with history, as Markdown and JSON; and the genesis
  pins, service keys and TSA roots needed to check them;
- `audit/`: the whole audit log, one JSON entry per line, and its status;
- `evidence/`: the service's own copies of the login replies, with the
  login system's keys as it fetched them (the replies that count are in
  the repository, under `ev/`);
- `software/verifier/`: the verifier's source with PyYAML's pure-Python
  code, runnable with plain `python3`; with `--image`, the container image
  too;
- `software/packages/`: when a repository uses a SAML login, the package
  files the verifier needs to check SAML replies (verifier_packages.py);
- `README.md`, `VERIFY.md` (what the signatures are and how to check
  them), and `MANIFEST.sha256`, timestamped by the TSA in `MANIFEST.tsr`.

QA makes one at study close-out and on request (WI-004).  It holds
personal data, so access to it is restricted like access to the server.
"""

import hashlib
import json
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

import qms_signer

from .. import __version__
from ..core import report as sig_report
from ..core import loginkeys, samlreply, sshsig, tsa
from ..core.docparse import CONFIG_FILES, parse_document
from ..core.errors import QmsError, ToolError
from ..core.gitio import Repo
from ..core.trust import build_chain
from ..core.verify import load_config, verify_ref
from . import anchor, audit, verifier_packages

VERIFIER_FILES = ["__init__.py", "core", "cli/__init__.py",
                  "cli/verify_main.py"]


class ExportError(QmsError):
    """No archive was made; the message says why."""


@dataclass
class RepoPart:
    name: str  # owner__name
    full_name: str
    commit: str
    documents: int
    example: str | None  # a signature tag, for VERIFY.md
    description: str  # Forgejo's description of the repository, or ""
    saml: bool = False  # a SAML login system is named, or was used
    login_example: str | None = None  # a signature made with OIDC or SAML


def _copy_verifier(dest):
    src = Path(qms_signer.__file__).parent
    for name in VERIFIER_FILES:
        path = src / name
        target = dest / "qms_signer" / name
        if path.is_dir():
            shutil.copytree(path, target,
                            ignore=shutil.ignore_patterns("__pycache__"))
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    yaml_src = Path(yaml.__file__).parent
    (dest / "yaml").mkdir()
    for py in yaml_src.glob("*.py"):  # the pure-Python code only
        shutil.copy2(py, dest / "yaml" / py.name)


def _image_ref(path):
    """The image's ID and name, from the saved image's manifest."""
    with tarfile.open(path) as tar:
        manifest = json.load(tar.extractfile("manifest.json"))
    entry = manifest[0]
    config = entry["Config"].removeprefix("blobs/sha256/")
    config = config.removesuffix(".json")
    tags = entry.get("RepoTags") or []
    return f"sha256:{config}", (tags[0] if tags else f"sha256:{config}")


def _repository(svc, full, rc, dest, now):
    try:
        description = (svc.forgejo.repository(full).get("description")
                       or "").strip()
    except QmsError as e:
        raise ExportError(f"{full}: Forgejo could not be read: {e}") from None
    mirror = svc.mirrors[full]
    with mirror.lock():
        mirror.ensure()
        with tempfile.TemporaryDirectory(prefix="qms-export-") as tmp:
            clone = Path(tmp) / "repo.git"
            try:
                mirror.repo.run("clone", "--quiet", "--mirror",
                                mirror.remote_url, str(clone))
            except ToolError as e:
                raise ExportError(f"{full}: the repository could not be "
                                  f"copied from Forgejo: {e}") from None
            repo = Repo(clone)
            bundle = dest / "repo.bundle"
            repo.run("bundle", "create", "--quiet", str(bundle), "--all")
            repo.run("bundle", "verify", "--quiet", str(bundle))
            branch = f"refs/heads/{rc.branch}"
            trust = build_chain(repo, branch, rc.pins)
            result = verify_ref(repo, branch, trust, history=True)
            config, _ = load_config(repo, trust.current)
            if result.commit is None or config is None:
                raise ExportError(f"{full}: {rc.branch} cannot be checked: "
                                  + "; ".join(result.errors))
            tree = {e.path: e for e in repo.ls_tree(result.commit)
                    if e.type == "blob"}
            docs = dest / "documents"
            paths = set(CONFIG_FILES) & set(tree)
            for d in result.documents:
                paths.add(d.path)
                content = repo.cat_blob(tree[d.path].oid)
                paths |= set(parse_document(d.path, content).assets) & set(
                    tree)
            for path in sorted(paths):
                target = docs / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(repo.cat_blob(tree[path].oid))
            keys = sshsig.allowed_signer_fingerprints(config.allowed_signers)
            (dest / "signature-report.md").write_text(sig_report.render(
                result, repo_path=f"{full} ({rc.branch})", service_keys=keys,
                now=now))
            (dest / "signature-report.json").write_text(json.dumps(
                sig_report.plain(result), indent=2) + "\n")
            (dest / "pins.toml").write_text(rc.pins.to_toml())
            (dest / "allowed_signers").write_bytes(config.allowed_signers)
            (dest / "tsa-roots.pem").write_bytes(config.tsa_roots)
            tags = [r.name.removeprefix("refs/tags/")
                    for r in repo.for_each_ref("refs/tags/sig/")]
            saml = any(ls.method == "saml"
                       for ls in config.policy.login_systems) or bool(
                repo.for_each_ref(f"{loginkeys.PREFIX}saml/"))
            with_login = [s.tag for d in result.documents
                          for s in d.signatures
                          if s.record and s.record.auth_method != "forgejo"]
    return RepoPart(dest.name, full, result.commit, len(result.documents),
                    tags[0] if tags else None, description, saml,
                    with_login[0] if with_login else None)


def _packages(source, dest):
    """Copies the package files for checking SAML logins; returns what
    VERIFY.md says they were made with."""
    if not source:
        raise ExportError(
            "a repository uses a SAML login, so the archive needs the "
            "package files its verifier checks SAML replies with: make "
            "them once with `qms-signer verifier-packages FOLDER`, then "
            "give `--packages FOLDER` (or set QMS_VERIFIER_PACKAGES)")
    problems = verifier_packages.check(source)
    if problems:
        raise ExportError(f"the package files in {source} are not usable: "
                          + "; ".join(problems))
    dest.mkdir(parents=True)
    for path in sorted(Path(source).iterdir()):
        if path.suffix == ".whl" or path.name == (
                verifier_packages.REQUIREMENTS):
            shutil.copy2(path, dest / path.name)
    binary = samlreply.xmlsec_binary() or "xmlsec1"
    try:
        out = subprocess.run([binary, "--version"], capture_output=True,
                             text=True).stdout.split()
        xmlsec = out[1] if len(out) > 1 else "unknown"
    except OSError:
        xmlsec = "unknown"
    return {"python": verifier_packages.PYTHON, "xmlsec1": xmlsec,
            "system": f"{platform.freedesktop_os_release().get('PRETTY_NAME')}"
            if hasattr(platform, "freedesktop_os_release")
            and Path("/etc/os-release").exists() else platform.platform()}


def _audit(svc, conn, dest):
    dest.mkdir()
    with (dest / "audit-log.jsonl").open("w") as f:
        for e in audit.entries(conn):
            f.write(json.dumps(e, sort_keys=True) + "\n")
    problems, count, last = audit.verify(conn)
    notes = []
    anchors = anchor.collect(svc, notes)
    problems += anchor.check(conn, anchors)
    newest, after = anchor.since_latest(conn, anchors)
    lines = [f"{count} entries; last hash {last}",
             f"chain: {'intact' if not problems else 'problems found'}"]
    lines += [f"problem: {p}" for p in problems]
    lines += [f"note: {n}" for n in notes]
    if newest:
        lines.append(f"{len(anchors)} anchors; the latest, {newest.tag}, "
                     f"covers entries up to {newest.entry}; {after} since")
    lines += [f"anchor {a.tag}: entry {a.entry}, hash {a.hash}"
              for a in sorted(anchors, key=lambda a: a.entry)]
    (dest / "chain-status.txt").write_text("\n".join(lines) + "\n")
    return problems


def make(svc, conn, out_dir, image=None, now=None, repos=None,
         packages=None):
    """Writes one archive under `out_dir`, of `repos` or by default every
    repository; returns its folder.  The audit log and the evidence store
    go in whole either way: the log's chain can only be checked whole.
    `packages` is the folder of package files for checking SAML logins,
    needed when a repository uses one."""
    cfg = svc.cfg
    if not cfg.repos:
        raise ExportError("no repositories are configured yet")
    chosen = list(dict.fromkeys(repos or cfg.repos))
    unknown = [full for full in chosen if full not in cfg.repos]
    if unknown:
        raise ExportError(f"{', '.join(unknown)}: not a repository "
                          "qms-signer looks after (it looks after "
                          f"{', '.join(cfg.repos)})")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    out = Path(out_dir) / f"qms-archive-{now.strftime('%Y%m%d-%H%M%S')}"
    out.mkdir(parents=True, mode=0o700)
    parts = []
    for full in chosen:
        dest = out / "repos" / full.replace("/", "__")
        dest.mkdir(parents=True)
        parts.append(_repository(svc, full, cfg.repos[full], dest, now))
    chain_problems = _audit(svc, conn, out / "audit")
    evidence = cfg.state_dir / "evidence"
    if evidence.exists():
        shutil.copytree(evidence, out / "evidence")
    software = out / "software"
    _copy_verifier(software / "verifier")
    made_with = None
    if any(p.saml for p in parts):
        try:
            made_with = _packages(packages, software / "packages")
        except ExportError:
            shutil.rmtree(out)
            raise
    image_ref = None
    if image:
        image = Path(image)
        shutil.copy2(image, software / image.name)
        image_ref = (image.name, *_image_ref(image))
    (out / "VERIFY.md").write_text(verify_md(parts, image_ref, made_with))
    (out / "README.md").write_text(readme(cfg, parts, image_ref, now,
                                          chain_problems, made_with))
    manifest = _manifest(out)
    token = None
    for url in cfg.tsa_urls:
        try:
            token = tsa.request_token(url, manifest)
            break
        except (OSError, ToolError):
            continue
    if token is None:
        shutil.rmtree(out)
        raise ExportError("the timestamping authority could not be reached "
                          "to timestamp the manifest")
    (out / "MANIFEST.tsr").write_bytes(token)
    audit.append(conn, "export", folder=str(out),
                 repos=[p.full_name for p in parts],
                 image=image_ref[2] if image_ref else None)
    return out


def _manifest(out):
    lines = []
    for path in sorted(p for p in out.rglob("*") if p.is_file()):
        rel = path.relative_to(out).as_posix()
        if rel.startswith("MANIFEST."):
            continue
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {rel}")
    data = ("\n".join(lines) + "\n").encode()
    (out / "MANIFEST.sha256").write_bytes(data)
    return data


def check(out, roots_pem=None):
    """Problems with an archive: files changed, missing or added since it
    was made, and (with the TSA roots) a manifest token that does not
    verify."""
    out = Path(out)
    data = (out / "MANIFEST.sha256").read_bytes()
    listed = {}
    for line in data.decode().splitlines():
        digest, _, rel = line.partition("  ")
        listed[rel] = digest
    problems = []
    for rel, digest in listed.items():
        path = out / rel
        if not path.is_file():
            problems.append(f"{rel} is missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            problems.append(f"{rel} has changed")
    for path in out.rglob("*"):
        rel = path.relative_to(out).as_posix()
        if path.is_file() and rel not in listed and not rel.startswith(
                "MANIFEST."):
            problems.append(f"{rel} was added")
    if roots_pem is not None:
        token = (out / "MANIFEST.tsr").read_bytes()
        info = tsa.token_info(token)
        if not tsa.verify_token(token, data, roots_pem, info.gen_time).ok:
            problems.append("MANIFEST.tsr does not verify for "
                            "MANIFEST.sha256")
    return problems


# --- the texts --------------------------------------------------------------

def _wrap(text, first=""):
    """A paragraph or list item wrapped for reading as plain text, with
    each `code span` kept on one line."""
    text = re.sub(r"`[^`]*`", lambda m: m.group().replace(" ", "\0"), text)
    return textwrap.fill(text, width=76, initial_indent=first,
                         subsequent_indent=" " * len(first),
                         break_long_words=False,
                         break_on_hyphens=False).replace("\0", " ")


def _sh(*commands, indent=""):
    """A block of shell commands, indented to sit under a list item."""
    return [indent + line if line else line
            for line in ("```sh", *commands, "```")]


def _names(items):
    return (", ".join(items[:-1]) + " and " + items[-1] if len(items) > 1
            else items[0])


def readme(cfg, parts, image_ref, now, chain_problems, made_with=None):
    names = [p.full_name for p in parts]
    what = (f"the repository {names[0]}, kept at {cfg.forgejo_url}"
            if len(parts) == 1 else
            f"{len(parts)} repositories, kept at {cfg.forgejo_url}: "
            f"{_names(names)}")
    lines = [
        "# Archive of signed documents", "",
        _wrap(f"This folder is an archive of {what}.  It was made on "
              f"{now.strftime('%Y-%m-%d at %H:%M:%S')} UTC by qms-signer "
              f"{__version__}, the institute's signing service.  It holds "
              "the documents, every electronic signature on them, and the "
              "evidence behind each signature, and it can be checked "
              "without the systems that made it."), "",
        _wrap("The documents were kept in git, a version-control system "
              "that keeps every version of every file.  They were approved "
              "with electronic signatures, which qms-signer recorded in the "
              "same repository.  `VERIFY.md` explains what the signatures "
              "are and how to check them."), "",
        _wrap("**Personal data.**  The archive shows who logged in and "
              "when, including failed logins.  Keep access to it "
              "restricted."), "",
        _wrap("**Certified copy.**  Under the institute's SOP-002, the "
              "archive becomes a certified copy once QA has checked it and "
              "signed a dated statement that it is one."), "",
        "## What it contains", ""]
    for p in parts:
        described = (f", described in Forgejo as \"{p.description}\""
                     if p.description else "")
        lines += [
            _wrap(f"`repos/{p.name}/`: the repository {p.full_name}"
                  f"{described}, as of commit {p.commit}:", "- "),
            _wrap("`repo.bundle`: the whole repository in one file that "
                  "git can read: every version of every document, every "
                  "branch and pull request, and the tags that hold the "
                  "signatures (`sig/`), their timestamps (`ts/`), the "
                  "login system's signed reply for each login (`ev/`), the "
                  "confirmations of the login system's keys (`loginkey/`) "
                  "and the audit-log anchors (`audit/`);", "  - "),
            _wrap(f"`documents/`: the {p.documents} controlled documents as "
                  "released, as plain Markdown files with their images, "
                  "and the `.qms/` files: the signer registry, the signing "
                  "policy, the keys of the service and of the confirmer, "
                  "and the TSA's certificates;",
                  "  - "),
            _wrap("`signature-report.md`: the signature report made with "
                  "the archive, with every signature and the result of "
                  "each check, document by document; "
                  "`signature-report.json` holds the same for programs;",
                  "  - "),
            _wrap("`pins.toml`, `allowed_signers` and `tsa-roots.pem`: "
                  "what the checks start from (`VERIFY.md` explains "
                  "them).", "  - ")]
    lines += [
        _wrap("`audit/audit-log.jsonl`: qms-signer's whole audit log "
              "(logins, signings, alerts and its own housekeeping), one "
              "entry per line.  Each entry includes a fingerprint of the "
              "one before, so a changed or deleted entry shows.  "
              "`audit/chain-status.txt` says whether that chain is intact "
              "and matches the anchors"
              + ("; **it found problems: read it first**." if chain_problems
                 else "."), "- "),
        _wrap("`evidence/`: the signing service's own copies of the "
              "institution login's replies, with the login system's keys "
              "as the service fetched them.  The checks do not use them: "
              "the replies that count are in the repository (`ev/`), and "
              "the keys they are checked with are the ones the confirmer "
              "recorded (`loginkey/`).", "- "),
        _wrap("`software/verifier/`: the program that checks the "
              "signatures, which runs with plain `python3` (`VERIFY.md`).",
              "- ")]
    if made_with:
        lines.append(_wrap(
            "`software/packages/`: the package files the verifier needs to "
            "check logins made with SAML: the pysaml2 library and what it "
            f"depends on, for Python {made_with['python']} on Linux "
            "(`VERIFY.md`).", "- "))
    if image_ref:
        lines.append(_wrap(
            f"`software/{image_ref[0]}`: the container image qms-signer "
            f"ran, `{image_ref[2]}` ({image_ref[1]}), which holds the same "
            "verifier.", "- "))
    else:
        lines.append("- No container image was included.")
    lines += [
        _wrap("`VERIFY.md`: what the signatures are and how to check "
              "them.", "- "),
        _wrap("`MANIFEST.sha256` and `MANIFEST.tsr`: a fingerprint "
              "(SHA-256) of every other file, and a timestamp of that list "
              "from an independent timestamping authority (TSA).", "- "),
        "",
        "## Checking that nothing has changed", "",
        _wrap("Open a terminal in this folder.  The first command "
              "recomputes every file's fingerprint and compares it with "
              "the list.  The others check the TSA's timestamp on the list, "
              "as of the time it was made, which shows the list itself is "
              "unchanged.  They need `sha256sum`, `openssl` and GNU `date` "
              "(standard on Linux; on macOS, install GNU coreutils and use "
              "`gsha256sum` and `gdate`)."), "",
        *_sh("sha256sum --check --quiet MANIFEST.sha256",
             "T=$(openssl ts -reply -in MANIFEST.tsr -token_in -text |",
             "    sed -n 's/^Time stamp: //p')",
             "openssl ts -verify -in MANIFEST.tsr -token_in \\",
             "    -data MANIFEST.sha256 \\",
             f"    -CAfile repos/{parts[0].name}/tsa-roots.pem \\",
             "    -attime \"$(date -u -d \"$T\" +%s)\""), "",
        _wrap("The first prints nothing when every file is as it was "
              "written, and names any file that is missing or differs.  "
              "The last prints `Verification: OK`; openssl may also "
              "print the name of its configuration file."), "",
        "## Checking the signatures", "",
        "See `VERIFY.md`.", ""]
    return "\n".join(lines)


def _saml_section(repo, made_with):
    py = made_with["python"]
    return [
        "## Before you start: logins made with SAML", "",
        _wrap("Some signatures in this archive were made after a login "
              "with SAML, one of the two kinds of institution login.  To "
              "check the login system's reply for those, the verifier "
              "needs two things besides Python: the pysaml2 library and "
              "the `xmlsec1` program.  Without them it reports each such "
              "signature as not valid, with the reason."), "",
        _wrap("**xmlsec1** is a standard program; install it with your "
              "system's package manager (the package is `xmlsec1` on "
              "Debian, Ubuntu, Fedora and Homebrew)."), "",
        _wrap("**pysaml2** and the 16 packages it depends on are in "
              "`software/packages/`, as the exact files the signing "
              f"service ran, for Python {py} on Linux (x86-64 and ARM).  "
              "Nothing needs to be downloaded.  Unpack the ones for your "
              "computer into a folder outside the archive:"), "",
        *_sh("mkdir /tmp/qms-packages",
             "for w in software/packages/*-any.whl \\",
             "         software/packages/*_$(uname -m).whl; do",
             "    [ -e \"$w\" ] || continue",
             f"    python{py} -m zipfile -e \"$w\" /tmp/qms-packages",
             "done",
             "export QMS_PACKAGES=/tmp/qms-packages"), "",
        _wrap(f"Then use `python{py}` wherever the commands below say "
              "`python3`.  If `/tmp` does not allow programs to run from "
              "it, use another folder.  `software/packages/"
              "requirements.txt` lists each file's SHA-256, for installing "
              "with `pip` instead."), "",
        _wrap(f"The files suit Python {py} only.  The archive was made on "
              f"{made_with['system']}, with xmlsec1 {made_with['xmlsec1']}"
              ".  If, years from now, no current system runs these files, "
              "install that release of that system in a virtual machine "
              "and run the commands there."), ""]


def verify_md(parts, image_ref, made_with=None):
    p = parts[0]
    repo = f"repos/{p.name}"
    example = p.example or "sig/<DOCUMENT>/<BLOB>/<ROLE>/<PERSON>"
    ts_example = "ts/" + example.removeprefix("sig/")
    ways = [
        "**With the archived verifier,** a program included here, which "
        "checks every signature and writes a report.  It needs Python 3.12 "
        "or later, `git`, `ssh-keygen` and `openssl`, and nothing else "
        "installed" + (", except for logins made with SAML (see *Before "
                       "you start*)." if made_with else ".")]
    if image_ref:
        ways.append("**With the archived container image,** the same "
                    "verifier as qms-signer ran it, for Docker or Podman.")
    ways.append(
        "**By hand,** one signature at a time, with `git`, `ssh-keygen` "
        "and `openssl` alone.  It is slower, but shows the checks do not "
        "depend on any program from the institute.")
    count = "three" if image_ref else "two"
    about = (
        "This archive holds documents that were approved with electronic "
        "signatures.  They were kept in git, a version-control system that "
        "keeps every version of every file.  The whole history is in "
        f"`{repo}/repo.bundle`, a single file that git can read.")
    if len(parts) > 1:
        about += (f"  The archive holds {len(parts)} repositories, each in "
                  "its own folder under `repos/`; the commands below use "
                  f"`{repo}`, so change the folder name for the others.")
    lines = [
        "# Checking the signatures", "",
        "## What this is about", "",
        _wrap(about), "",
        _wrap("Each **signature** is a record that a named person approved "
              "one exact version of one document, in a stated role (such "
              "as Author, Approver or QA Representative) and with a stated "
              "meaning, at a stated time.  The records were made by "
              "qms-signer, the institute's signing service, at the moment "
              "of signing, after it had the person log in again.  Each "
              "record is kept in the repository as a git tag named after "
              "the document, the version of its content, the role and the "
              "person, for example:"), "",
        f"    {example}", "",
        _wrap("A second tag of the same name, starting `ts/` instead of "
              "`sig/`, holds a timestamp for it."), "",
        "## What checking a signature shows", "",
        _wrap("**The record has not changed since it was made.**  An "
              "independent timestamping authority (TSA) timestamped each "
              "record when it was made; any later change breaks the "
              "timestamp.", "1. "),
        _wrap("**It was made by the signing service.**  qms-signer signed "
              "each record with its own key, whose public half is listed "
              "in the repository.", "2. "),
        _wrap("**It is for exactly this content.**  The record gives the "
              "SHA-256 fingerprint of the document as signed.", "3. "),
        _wrap("**The person was allowed to sign it.**  The record names "
              "the version of the signer registry in force, which lists "
              "each person's roles and the dates they may sign.", "4. "),
        _wrap("**The person logged in to sign it.**  For a signature made "
              "with the institution login, the repository holds the login "
              "system's own signed reply (a tag starting `ev/`).  The "
              "reply names the person and the time, and was made for a "
              "request that lists this document, content and role.  It is "
              "checked with a key of the login system that a second party, "
              "the **confirmer**, fetched from the login system itself and "
              "recorded (a tag starting `loginkey/`).  The confirmer is "
              "run by the administrator of the git server, not by whoever "
              "runs the signing service, so the signing service alone "
              "cannot make a signature in someone's name.", "5. "),
        "",
        _wrap("The verifier also checks each document as a whole: that "
              "every required role signed, that the policy's separation of "
              "duties was kept (for example, that QA did not approve a "
              "document they wrote), and that the Approvals table in each "
              "released document matches its signatures."), "",
        "## What the checks start from", "",
        _wrap(f"The checks trust three files in `{repo}/`.  Compare them "
              "with the institute's records before relying on the "
              "results:"), "",
        _wrap("`pins.toml`: the fingerprints of the first approved version "
              "of the registry, the policy, the service's key and the "
              "TSA's certificates.  The institute's director and QA "
              "approved that version on paper, in the **genesis record**, "
              "and the two should be identical.  A later change to those "
              "files counts only if it was itself signed under the version "
              "before.", "- "),
        _wrap("`allowed_signers`: the public keys of the signing service "
              "(`qms-signing-service`) and of the confirmer "
              "(`qms-login-confirmer`).", "- "),
        _wrap("`tsa-roots.pem`: the TSA's certificates.", "- "),
        "",
        f"## {count.capitalize()} ways to check", "",
        f"There are {count} ways to check the signatures in this archive:",
        ""]
    lines += [_wrap(w, f"{i}. ") for i, w in enumerate(ways, 1)]
    lines += [
        "",
        _wrap("Open a terminal in this folder, the one that holds this "
              "file, and run the commands from there."), ""]
    if made_with:
        lines += _saml_section(repo, made_with)
    lines += [
        "## With the archived verifier", "",
        _wrap("First make a working copy of the repository from the "
              "bundle, outside this folder so the archive stays unchanged, "
              "then run the verifier on it:"), "",
        *_sh(f"git clone --quiet --mirror {repo}/repo.bundle \\",
             "    /tmp/qms-repo.git",
             "PYTHONPATH=software/verifier:$QMS_PACKAGES \\"
             if made_with else "PYTHONPATH=software/verifier \\",
             "    python3 -m qms_signer.cli.verify_main \\",
             f"    --repo /tmp/qms-repo.git --pins {repo}/pins.toml \\",
             "    report main --history"), "",
        _wrap("It prints the signature report: a summary, then each "
              "controlled document on `main` with its signatures and the "
              "result of every check, and, with `--history`, the "
              "signatures on earlier versions.  The summary's `Result` line "
              "should read `OK`, with every document complete.  The report "
              f"should match `{repo}/signature-report.md`, which was made "
              "with the archive."), ""]
    if image_ref:
        lines += [
            "## With the archived container image", "",
            _wrap(f"The archive includes the container image qms-signer "
                  f"ran, `{image_ref[2]}`.  It holds the same verifier, so "
                  "it gives the same report without Python on your "
                  "computer.  It needs Docker or Podman, and the working "
                  "copy of the repository made in the previous section."),
            "",
            *_sh(f"docker load -i software/{image_ref[0]}",
                 "docker run --rm --user \"$(id -u):$(id -g)\" \\",
                 "    -v \"$PWD:/archive:ro\" \\",
                 "    -v /tmp/qms-repo.git:/repo:ro \\",
                 f"    {image_ref[2]} qms-verify --repo /repo \\",
                 f"    --pins /archive/{repo}/pins.toml \\",
                 "    report main --history"),
            "",
            "With Podman, replace `docker` with `podman`.", ""]
    lines += [
        "## By hand", "",
        _wrap(f"These steps check one signature, `{example}`.  For "
              "another, change `TAG` in step 2.  They need `git`, "
              "`ssh-keygen` (OpenSSH 8.1 or later), `openssl`, and GNU "
              "`date` (standard on Linux; on macOS, install GNU coreutils "
              "and use `gdate`).  Run them in order, in the same terminal: "
              "step 1 remembers this folder as `$A` and moves into a "
              "working copy of the repository."), "",
        _wrap("Make a working copy of the repository from the bundle, and "
              "check that the bundle is complete.  git can check a bundle "
              "only from inside a repository, hence the copy first.",
              "1. "), "",
        *_sh("A=\"$PWD\"",
             "rm -rf /tmp/qms-check.git",
             f"git clone --quiet --mirror \"$A/{repo}/repo.bundle\" \\",
             "    /tmp/qms-check.git",
             "cd /tmp/qms-check.git",
             f"git bundle verify --quiet \"$A/{repo}/repo.bundle\"",
             indent="   "), "",
        _wrap("No output means the bundle is complete and intact.", "   "),
        "",
        _wrap("Read the signature record.  It is the tag's message: who "
              "signed, which document and version, the role and meaning, "
              "when, and how they logged in.  The SSH signature after it is "
              "cut off here, to be checked in step 4.", "2. "), "",
        *_sh(f"TAG={example}",
             "git cat-file tag \"$TAG\" > tag.raw",
             "sed '/^-----BEGIN SSH SIGNATURE-----$/,$d' tag.raw",
             indent="   "), "",
        _wrap("You should see lines such as `Document:`, `Role:`, "
              "`Meaning:`, `Signer:` and `Signed-At:`.", "   "), "",
        _wrap("Check the timestamp.  This shows the record has not changed "
              "since the TSA timestamped it, and when that was.  The `ts/` "
              "tag of the same name holds the TSA's token, made over the "
              "whole signature tag.", "3. "), "",
        *_sh("git cat-file tag \"ts/${TAG#sig/}\" |",
             "    sed -n 's/^RFC3161-Token: //p' | base64 -d > token.der",
             "T=$(openssl ts -reply -in token.der -token_in -text |",
             "    sed -n 's/^Time stamp: //p')",
             "echo \"timestamped at $T\"",
             "openssl ts -verify -in token.der -token_in -data tag.raw \\",
             f"    -CAfile \"$A/{repo}/tsa-roots.pem\" \\",
             "    -attime \"$(date -u -d \"$T\" +%s)\"",
             indent="   "), "",
        _wrap("You should see `timestamped at` and the time, then "
              "`Verification: OK`; openssl may also print the name of its "
              "configuration file.", "   "), "",
        _wrap("Check the service's signature.  This shows the record was "
              "made by qms-signer, with the key listed in "
              "`allowed_signers`, and that the key was valid at the time of "
              "the timestamp.  The signature covers every byte before the "
              "line `-----BEGIN SSH SIGNATURE-----`.", "4. "), "",
        *_sh("sed -n '/^-----BEGIN SSH SIGNATURE-----$/,$p' tag.raw "
             "> tag.sig",
             "sed '/^-----BEGIN SSH SIGNATURE-----$/,$d' tag.raw "
             "> tag.payload",
             f"ssh-keygen -Y verify -f \"$A/{repo}/allowed_signers\" \\",
             "    -I qms-signing-service -n git -s tag.sig \\",
             "    -O verify-time=\"$(date -u -d \"$T\" +%Y%m%d%H%M%SZ)\" \\",
             "    < tag.payload",
             indent="   "), "",
        _wrap("You should see `Good \"git\" signature for "
              "qms-signing-service`.  `allowed_signers` here is the version "
              "in force when the archive was made; a key removed since is "
              "in the history of `.qms/allowed_signers` "
              "(`git log -p -- .qms/allowed_signers`).", "   "), "",
        _wrap("Check the content.  This shows the signature is for exactly "
              "this version of the document.  The tag points at the "
              "document as signed, which is the file with its Approvals "
              "table's Name and Signature/Date cells left blank: qms-signer "
              "fills them in once everyone has signed.  Its SHA-256 "
              "fingerprint must equal the record's `Content-SHA256`.",
              "5. "), "",
        *_sh("BLOB=$(git cat-file tag \"$TAG\" | sed -n 's/^object //p')",
             "git cat-file -p \"$BLOB\" | sha256sum",
             "sed -n 's/^Content-SHA256: //p' tag.raw",
             indent="   "), "",
        _wrap("The two 64-character fingerprints should be the same.  To "
              "compare the signed version with the released file, use "
              "`git show main:<Path from the record>` and `diff`: only the "
              "Name and Signature/Date cells differ.", "   "), "",
        _wrap("Check that the signer could sign.  The record's `Registry` "
              "line names the version of the signer registry "
              "(`.qms/signers.yaml`) in force when they signed.  It lists "
              "each person with their roles, the kinds of document they "
              "may sign, and the dates between which they may sign.",
              "6. "), "",
        *_sh("git cat-file -p \"$(sed -n 's/^Registry: .* //p' tag.raw)\"",
             indent="   "), "",
        _wrap("Find the signer (the record's `Signer-Id`) and check that "
              "they held the record's `Role` for this kind of document on "
              "the date signed.", "   "), "",
    ]
    if p.login_example:
        lines += [
            _wrap("Look at the login.  For a signature made with the "
                  "institution login, the record's `Auth-Evidence` line "
                  "gives the SHA-256 of the login system's reply, which "
                  "is kept under the tag `ev/` and that SHA-256, with the "
                  "request to sign it was made for (the intent).  This "
                  f"example uses `{p.login_example}`.", "7. "), "",
            *_sh(f"TAG={p.login_example}",
                 "EV=$(git cat-file tag \"$TAG\" |",
                 "    sed -n 's/^Auth-Evidence: sha256://p')",
                 "git cat-file blob \"ev/$EV\"",
                 "git for-each-ref 'refs/tags/loginkey/'",
                 indent="   "), "",
            _wrap("The first output shows the reply and the intent, which "
                  "lists the document, content and role.  The second lists "
                  "the keys of the login system that the confirmer "
                  "recorded; `git cat-file -p` on one of those tags shows "
                  "the record and its timestamp.  Checking the reply's own "
                  "signature by hand is long; the verifier does it.",
                  "   "), ""]
    lines += [
        _wrap("These steps do not check each document as a whole (that "
              "every required role signed, the separation of duties, the "
              "Approvals table), nor that the registry version itself was "
              "approved, nor the login system's signature on its reply.  "
              "The verifier checks those."), ""]
    return "\n".join(lines)
