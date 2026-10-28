#!/usr/bin/env bash
# Make the demo TSA's root certificate, signing key and certificate chain.
#
# Usage: make-demo-ca.sh <output-dir>
#
# Writes:
#   root.pem           demo root certificate (copied into .qms/tsa-roots.pem)
#   tsa-key.pem        TSA signing key, encrypted with the password below
#   tsa-key.passwd     that password: $TSA_KEY_PASSWORD if set (the TSA
#                      container has no shell to read it from a file),
#                      otherwise a random one
#   tsa-cert.pem       TSA certificate
#   chain.pem          TSA certificate followed by the root, for
#                      timestamp-server --certificate-chain-path
#
# Demo only: the root key is thrown away after signing, and nothing here is
# fit for a real TSA.  Does nothing if chain.pem already exists, because a
# new chain would stop earlier timestamps from verifying.
set -euo pipefail

out=${1:?usage: make-demo-ca.sh <output-dir>}
mkdir -p "$out"
cd "$out"

if [[ -f chain.pem ]]; then
    echo "make-demo-ca: $out/chain.pem exists, leaving it alone"
    exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/root.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_root
[dn]
O = Demo Institute
CN = Demo Institute Timestamping Root
[v3_root]
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$tmp/tsa.cnf" <<'EOF'
[v3_tsa]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
# RFC 3161 section 2.3 and OpenSSL both require this to be critical.
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/root-key.pem"
openssl req -new -x509 -key "$tmp/root-key.pem" -config "$tmp/root.cnf" \
    -days 3650 -sha256 -out root.pem

if [[ -n "${TSA_KEY_PASSWORD:-}" ]]; then
    printf "%s\n" "$TSA_KEY_PASSWORD" > tsa-key.passwd
else
    openssl rand -hex 24 > tsa-key.passwd
fi
chmod 600 tsa-key.passwd
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/tsa-key-plain.pem"
openssl pkcs8 -topk8 -in "$tmp/tsa-key-plain.pem" -v2 aes-256-cbc \
    -passout file:tsa-key.passwd -out tsa-key.pem
chmod 600 tsa-key.pem
openssl req -new -key "$tmp/tsa-key-plain.pem" \
    -subj "/O=Demo Institute/CN=Demo Institute TSA" -out "$tmp/tsa.csr"
openssl x509 -req -in "$tmp/tsa.csr" -CA root.pem -CAkey "$tmp/root-key.pem" \
    -set_serial "0x$(openssl rand -hex 16)" -days 1825 -sha256 -extfile "$tmp/tsa.cnf" \
    -extensions v3_tsa -out tsa-cert.pem

cat tsa-cert.pem root.pem > chain.pem
echo "make-demo-ca: wrote $out"
