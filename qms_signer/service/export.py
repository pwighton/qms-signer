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
- `evidence/`: the stored login replies, with the keys or metadata needed
  to check each;
- `software/verifier/`: the verifier's source with PyYAML's pure-Python
  code, runnable with plain `python3`; with `--image`, the container image
  too;
- `README.md`, `VERIFY.md` (checking a signature by hand), and
  `MANIFEST.sha256`, timestamped by the TSA in `MANIFEST.tsr`.

QA makes one at study close-out and on request (WI-004).  It holds
personal data, so access to it is restricted like access to the server.
"""

import hashlib
import json
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

import qms_signer

from .. import __version__
from ..core import report as sig_report
from ..core import sshsig, tsa
from ..core.docparse import CONFIG_FILES, parse_document
from ..core.errors import QmsError, ToolError
from ..core.gitio import Repo
from ..core.trust import build_chain
from ..core.verify import load_config, verify_ref
from . import anchor, audit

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
    return RepoPart(dest.name, full, result.commit, len(result.documents),
                    tags[0] if tags else None)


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


def make(svc, conn, out_dir, image=None, now=None):
    """Writes one archive under `out_dir`; returns its folder."""
    cfg = svc.cfg
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    out = Path(out_dir) / f"qms-archive-{now.strftime('%Y%m%d-%H%M%S')}"
    out.mkdir(parents=True, mode=0o700)
    parts = []
    for full, rc in cfg.repos.items():
        dest = out / "repos" / full.replace("/", "__")
        dest.mkdir(parents=True)
        parts.append(_repository(svc, full, rc, dest, now))
    chain_problems = _audit(svc, conn, out / "audit")
    evidence = cfg.state_dir / "evidence"
    if evidence.exists():
        shutil.copytree(evidence, out / "evidence")
    software = out / "software"
    _copy_verifier(software / "verifier")
    image_ref = None
    if image:
        image = Path(image)
        shutil.copy2(image, software / image.name)
        image_ref = (image.name, *_image_ref(image))
    (out / "VERIFY.md").write_text(verify_md(parts, image_ref))
    (out / "README.md").write_text(readme(cfg, parts, image_ref, now,
                                          chain_problems))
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

def readme(cfg, parts, image_ref, now, chain_problems):
    lines = [
        "# QMS archive", "",
        f"Made {now.strftime('%Y-%m-%d %H:%M:%S')} UTC by qms-signer "
        f"{__version__}, from {cfg.forgejo_url}.", "",
        "It holds the controlled documents, every signature and the "
        "evidence behind them, and can be checked without Forgejo or "
        "qms-signer.  It contains personal data (logins, failed logins); "
        "keep access to it restricted.  Under SOP-002 it becomes a certified "
        "copy once QA has checked it and signed a dated statement that it "
        "is one.", "",
        "## Contents", ""]
    for p in parts:
        lines += [f"- `repos/{p.name}/`: {p.full_name} at {p.commit}:",
                  "  - `repo.bundle`: every branch, tag (signatures `sig/`, "
                  "timestamps `ts/`, audit-log anchors `audit/`) and pull "
                  "request; `git bundle verify`, run inside any "
                  "repository, checks it;",
                  f"  - `documents/`: the {p.documents} controlled documents "
                  "as plain Markdown, with their images, and the `.qms/` "
                  "files;",
                  "  - `signature-report.md` and `.json`: every signature "
                  "checked, with history;",
                  "  - `pins.toml`, `allowed_signers`, `tsa-roots.pem`: what "
                  "the checks start from."]
    lines += [
        "- `audit/audit-log.jsonl`: the whole audit log; "
        "`audit/chain-status.txt`: its chain and anchors"
        + (" (**problems were found**)" if chain_problems else "") + ";",
        "- `evidence/`: the identity providers' signed login replies, with "
        "the keys or metadata needed to check each;",
        "- `software/verifier/`: the verifier, runnable with plain "
        "`python3` (see `VERIFY.md`);"]
    if image_ref:
        lines.append(f"- `software/{image_ref[0]}`: the container image "
                     f"qms-signer ran, `{image_ref[2]}` ({image_ref[1]});")
    else:
        lines.append("- no container image was included;")
    lines += [
        "- `VERIFY.md`: how to check a signature;",
        "- `MANIFEST.sha256`: a SHA-256 for every other file, timestamped "
        "by the TSA in `MANIFEST.tsr`.", "",
        "## Checking that the archive has not changed", "",
        "    sha256sum -c MANIFEST.sha256",
        "    openssl ts -verify -in MANIFEST.tsr -token_in \\",
        "        -data MANIFEST.sha256 -CAfile repos/"
        f"{parts[0].name if parts else '<repo>'}/tsa-roots.pem", ""]
    return "\n".join(lines)


def verify_md(parts, image_ref):
    p = parts[0]
    example = p.example or "sig/<DOCUMENT>/<BLOB>/<ROLE>/<PERSON>"
    ts_example = "ts/" + example.removeprefix("sig/")
    lines = [
        "# Checking signatures", "",
        "Three ways, from most to least convenient: the archived verifier, "
        "the archived container image (if included), or by hand with "
        "`git`, `ssh-keygen` and `openssl`.  Run the commands from this "
        "folder.", "",
        "## With the archived verifier", "",
        "Needs Python 3.12 or later, `git`, `ssh-keygen` and `openssl`; "
        "nothing to install.", "",
        "```sh",
        f"git clone --quiet --mirror repos/{p.name}/repo.bundle "
        "/tmp/qms-repo.git",
        "PYTHONPATH=software/verifier python3 -m qms_signer.cli.verify_main "
        "\\",
        f"    --repo /tmp/qms-repo.git --pins repos/{p.name}/pins.toml \\",
        "    report main --history",
        "```", "",
        f"The result should match `repos/{p.name}/signature-report.md`.", ""]
    if image_ref:
        lines += [
            "## With the archived container image", "",
            "On the copy of the repository made above:", "",
            "```sh",
            f"docker load -i software/{image_ref[0]}",
            "docker run --rm --user \"$(id -u):$(id -g)\" "
            "-v \"$PWD:/archive:ro\" \\",
            "    -v /tmp/qms-repo.git:/repo:ro "
            f"{image_ref[2]} qms-verify --repo /repo \\",
            f"    --pins /archive/repos/{p.name}/pins.toml report main "
            "--history",
            "```", "",
            "`podman` works the same way.", ""]
    lines += [
        "## By hand", "",
        "Needs `git`, `ssh-keygen` (OpenSSH 8.1 or later), `openssl`, and "
        "GNU `date`.  Each step is a shell command; together they check one "
        f"signature, `{example}`.", "",
        "1. Copy the repository out of the bundle, and check the bundle "
        "(git checks a bundle from inside a repository):", "",
        "```sh",
        "A=\"$PWD\"",
        "rm -rf /tmp/qms-check.git",
        f"git clone --quiet --mirror \"$A/repos/{p.name}/repo.bundle\" "
        "/tmp/qms-check.git",
        "cd /tmp/qms-check.git",
        f"git bundle verify --quiet \"$A/repos/{p.name}/repo.bundle\"",
        "```", "",
        "2. Read the signature record: who signed, what, the role and "
        "meaning, when, and how they logged in.  It is the tag's message, "
        "before the SSH signature:", "",
        "```sh",
        f"git cat-file tag {example} > tag.raw",
        "sed '/^-----BEGIN SSH SIGNATURE-----$/,$d' tag.raw",
        "```", "",
        "3. Check the timestamp.  The `ts/` tag of the same name holds the "
        "TSA's token over the whole signature tag; its time is when the "
        "signature existed:", "",
        "```sh",
        f"git cat-file tag {ts_example} | sed -n 's/^RFC3161-Token: //p' "
        "| base64 -d > token.der",
        "T=$(openssl ts -reply -in token.der -token_in -text "
        "| sed -n 's/^Time stamp: //p')",
        "echo \"timestamped at $T\"",
        "openssl ts -verify -in token.der -token_in -data tag.raw \\",
        f"    -CAfile \"$A/repos/{p.name}/tsa-roots.pem\" "
        "-attime \"$(date -u -d \"$T\" +%s)\"",
        "```", "",
        "4. Check the service's signature, as of that time.  It covers "
        "every byte before the line `-----BEGIN SSH SIGNATURE-----`:", "",
        "```sh",
        "sed -n '/^-----BEGIN SSH SIGNATURE-----$/,$p' tag.raw > tag.sig",
        "sed '/^-----BEGIN SSH SIGNATURE-----$/,$d' tag.raw > tag.payload",
        f"ssh-keygen -Y verify -f \"$A/repos/{p.name}/allowed_signers\" \\",
        "    -I qms-signing-service -n git -s tag.sig \\",
        "    -O verify-time=\"$(date -u -d \"$T\" +%Y%m%d%H%M%SZ)\" "
        "< tag.payload",
        "```", "",
        "`allowed_signers` here is the version in force when the archive "
        "was made; a key removed since is in the history of "
        "`.qms/allowed_signers` (`git log -p -- .qms/allowed_signers`).", "",
        "5. Check the content.  The tag points at the document as signed: "
        "the file with its Approvals table's Name and Signature/Date cells "
        "blank.  Its SHA-256 is the record's `Content-SHA256`:", "",
        "```sh",
        f"BLOB=$(git cat-file tag {example} | sed -n 's/^object //p')",
        "git cat-file -p \"$BLOB\" | sha256sum",
        "sed -n 's/^Content-SHA256: //p' tag.raw",
        "```", "",
        "   To compare it with the released file, "
        "`git show main:<Path from the record>` and `diff`: only the Name "
        "and Signature/Date cells differ.", "",
        "6. Check that the signer could sign.  The record's `Registry` line "
        "names the version of `.qms/signers.yaml` used, with the person's "
        "roles, the kinds of document they may sign, and the dates they may "
        "sign between:", "",
        "```sh",
        "git cat-file -p \"$(sed -n 's/^Registry: .* //p' tag.raw)\"",
        "```", ""]
    return "\n".join(lines)
