# One image for the demo's tsa-init, setup and runner services and for
# qms-signer's web app, worker and command-line tools.
ARG PYTHON_IMAGE=python:3.12.15-slim-trixie
FROM ${PYTHON_IMAGE}

# The core needs git, ssh-keygen and openssl; the SAML code needs xmlsec1.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        git openssh-client openssl xmlsec1 \
 && rm -rf /var/lib/apt/lists/*

# The demo's runner for the confirmer of login-system keys (demo/runner).
ARG RUNNER_VERSION=13.3.0
ARG RUNNER_SHA256=29c95bf65db9444abdd08851c46c26fd81fc6849033d2b055cadcedb1014c5de
ADD --checksum=sha256:${RUNNER_SHA256} --chmod=755 \
    https://code.forgejo.org/forgejo/runner/releases/download/v${RUNNER_VERSION}/forgejo-runner-${RUNNER_VERSION}-linux-amd64 \
    /usr/local/bin/forgejo-runner

WORKDIR /app
COPY pyproject.toml README.md ./
COPY qms_signer ./qms_signer
# Indirect dependencies are limited to releases at least two weeks old, as
# the direct ones are; pip 26 or later has --uploaded-prior-to.
RUN pip install --no-cache-dir pip==26.2.1 \
 && pip install --no-cache-dir --uploaded-prior-to 2026-10-15T00:00:00Z \
        '.[service,saml]'
# The package files an archive's verifier checks SAML logins with: the
# versions just installed, for `qms-signer export` to copy into archives.
ENV QMS_VERIFIER_PACKAGES=/opt/qms-verifier-packages
RUN qms-signer verifier-packages ${QMS_VERIFIER_PACKAGES}
COPY deploy ./deploy
COPY demo ./demo

# Named volumes take the ownership of their mount points from the image.
RUN useradd --uid 1000 --create-home qms \
 && mkdir -p /state /tsa /confirm \
 && chown qms:qms /state /tsa /confirm
USER qms
