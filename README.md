# qms-signer

Part 11 electronic signatures for a QMS kept in git and Forgejo.  The design
is `20261026-forgejo-reauth-to-approve-via-signing-service.md` and the build
plan `20261028-forgejo-reauth-to-approve-via-signing-service--implementation-plan.md`
(both one directory up).

Status: milestones M1, M2 and D1: the verifier, the checks of `main`, and
the demo infrastructure (`demo/README.md`).

## Setup

System Python 3.12 has no `ensurepip` in the development sandbox, so:

```
python3.12 -m venv --without-pip .venv
.venv/bin/python -I get-pip.py
.venv/bin/pip install -e '.[dev]'
```

The verifier also needs `git`, `ssh-keygen` and `openssl` on `PATH`
(tested with git 2.43, OpenSSH 9.6 and OpenSSL 3.0); `QMS_GIT`,
`QMS_SSH_KEYGEN` and `QMS_OPENSSL` override them.

## Use

```
qms-verify ref [REV]            every controlled document at REV
qms-verify tag TAG              one signature tag
qms-verify report [REV]         the signature report (--doc, --history, -o)
qms-verify fill PATH            write the Approvals table from signatures
qms-verify clear PATH           blank the Name and Signature/Date cells
qms-verify trust [REV]          the chain of changes to the .qms/ files
qms-verify trust --init [REV]   genesis pins for the .qms/ files at REV
```

Common options: `--repo PATH`, `--json`, and `--pins FILE` (or the
`QMS_VERIFY_PINS` variable) naming the genesis pins.  `ref --signatures-only`
skips the Approvals table check, as on a pull request still collecting
signatures.  Exit status: 0 when everything checks out, 1 when something
does not, 2 for usage or configuration errors.

The pins are the genesis commit and the blob IDs of the four `.qms/` files,
as approved in the genesis record; keep the file outside the repository.
From there the verifier believes a change to a `.qms/` file only if it was
signed under the versions in force before it.  `--trust-history` trusts the
ref's own history instead, for development only, and says so.

The report is Markdown (or JSON); any Markdown tool can convert it, and
qms-signer itself never calls one.

## Tests

```
.venv/bin/python -m pytest -q
```

They need no network: the TSA is `openssl ts -reply` on a local port, with
the key and chain from `demo/tsa/make-demo-ca.sh`, and SSH keys are made per
test session.
