# One image for the demo's tsa-init and setup services, and later for
# qms-signer's web app, worker and command-line tools.
ARG PYTHON_IMAGE=python:3.12.15-slim-trixie
FROM ${PYTHON_IMAGE}

# The core needs git, ssh-keygen and openssl; the SAML code needs xmlsec1.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        git openssh-client openssl xmlsec1 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY qms_signer ./qms_signer
RUN pip install --no-cache-dir .
COPY demo ./demo

# Named volumes take the ownership of their mount points from the image.
RUN useradd --uid 1000 --create-home qms \
 && mkdir -p /state /tsa \
 && chown qms:qms /state /tsa
USER qms
