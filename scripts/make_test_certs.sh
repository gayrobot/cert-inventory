#!/bin/sh
# Make the three test certificates used for the P2 osquery capture.
#
# Usage: scripts/make_test_certs.sh <key-dir> <cert-dir>
#
# Both directories must be OUTSIDE the repo. Private keys go to <key-dir> only
# and are never committed; <cert-dir> gets the public PEM certificates, which
# are the only files copied into the tart VM. All names are example.test.
#
#   test-p256-root.pem   self-signed CA, ECDSA P-256, ecdsa-with-SHA256
#   test-p384-root.pem   self-signed CA, ECDSA P-384, ecdsa-with-SHA384
#   device01.pem         RSA-2048 client identity, signed by the P-384 CA
#
# Extensions are in a config file (not -addext) so the script works the same
# with OpenSSL 3+/4 and LibreSSL. Tested with OpenSSL 4.1.0.
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <key-dir> <cert-dir>" >&2
    exit 2
fi
KEYS=$1
CERTS=$2

repo_root=$(git rev-parse --show-toplevel 2>/dev/null || echo "")
for d in "$KEYS" "$CERTS"; do
    mkdir -p "$d"
    abs=$(cd "$d" && pwd -P)
    if [ -n "$repo_root" ]; then
        case "$abs/" in
            "$(cd "$repo_root" && pwd -P)"/*)
                echo "refusing: $d is inside the repo" >&2
                exit 1
                ;;
        esac
    fi
done
chmod 700 "$KEYS"
umask 077

CNF="$KEYS/ext.cnf"
cat >"$CNF" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[v3_device]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:device01.example.test
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

# (a) P-256 root
openssl ecparam -name prime256v1 -genkey -noout -out "$KEYS/test-p256-root.key"
openssl req -new -x509 -sha256 -days 3650 -config "$CNF" -extensions v3_ca \
    -key "$KEYS/test-p256-root.key" \
    -subj "/CN=Test P-256 Root CA/O=example.test" \
    -out "$CERTS/test-p256-root.pem"

# (b) P-384 root
openssl ecparam -name secp384r1 -genkey -noout -out "$KEYS/test-p384-root.key"
openssl req -new -x509 -sha384 -days 3650 -config "$CNF" -extensions v3_ca \
    -key "$KEYS/test-p384-root.key" \
    -subj "/CN=Test P-384 Root CA/O=example.test" \
    -out "$CERTS/test-p384-root.pem"

# (c) RSA-2048 device identity, signed by the P-384 root
openssl genrsa -out "$KEYS/device01.key" 2048
openssl req -new -sha256 -config "$CNF" \
    -key "$KEYS/device01.key" \
    -subj "/CN=device01.example.test/O=example.test" \
    -out "$KEYS/device01.csr"
openssl x509 -req -sha384 -days 825 -extfile "$CNF" -extensions v3_device \
    -in "$KEYS/device01.csr" \
    -CA "$CERTS/test-p384-root.pem" -CAkey "$KEYS/test-p384-root.key" \
    -CAcreateserial -CAserial "$KEYS/test-p384-root.srl" \
    -out "$CERTS/device01.pem"

chmod 644 "$CERTS"/*.pem
for c in test-p256-root test-p384-root device01; do
    openssl x509 -in "$CERTS/$c.pem" -noout -subject -issuer -enddate -fingerprint -sha256
done
