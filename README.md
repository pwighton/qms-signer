# qms-signer

Part 11 electronic signatures for a QMS kept in git and Forgejo.  The design
is `20261026-forgejo-reauth-to-approve-via-signing-service.md` and the build
plan `20261028-forgejo-reauth-to-approve-via-signing-service--implementation-plan.md`
(both one directory up).

Status: milestone M1, the verifier core.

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
qms-verify --repo PATH ref [REV]        every controlled document at REV
qms-verify --repo PATH tag sig/...      one signature tag
```

Add `--json` for machine-readable output.  Exit status: 0 when everything
checks out, 1 when something does not, 2 for usage errors.

Until milestone M2, the versions of the `.qms/` files that the verifier
trusts are taken from the ref's own history (the output says so), or from
`--trust-file`.  M2 replaces this with the genesis pin and the chain of
signed changes.

## Tests

```
.venv/bin/python -m pytest -q
```

They need no network: the TSA is `openssl ts -reply` on a local port, with
the key and chain from `demo/tsa/make-demo-ca.sh`, and SSH keys are made per
test session.
