#!/usr/bin/env bash
# Creates the certificates and keys the services use. Run from the pki/ folder.
#
# Policy (FIX-001):
#   * Private keys are written to $PKI_KEY_DIR (default: pki/private/, git-ignored)
#     and are NEVER committed. In production keys are generated inside the HSM /
#     offline CA ceremony; this script only produces throwaway demo material.
#   * Classical interim: ECDSA P-384 keys, SHA-384 signatures.
#   * Root CA validity 10 years (was 20); leaf certificates 397 days (was 825).
#   * Post-quantum pilot: if the local OpenSSL supports ML-DSA (OpenSSL >= 3.5),
#     a parallel ML-DSA-65 root ("PQ pilot") is created for hybrid-PKI testing.
#     If ML-DSA is not available it is skipped -- never faked.
set -euo pipefail
cd "$(dirname "$0")"
PKI_KEY_DIR="${PKI_KEY_DIR:-private}"
mkdir -p certs "$PKI_KEY_DIR"
chmod 700 "$PKI_KEY_DIR"
umask 077

ROOT_DAYS=3650
LEAF_DAYS=397

# Internal root CA: ECDSA P-384, SHA-384
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha384 -days "$ROOT_DAYS" \
  -keyout "$PKI_KEY_DIR/root-ca.key" -out certs/root-ca.crt \
  -subj "/CN=AcmePay Internal Root CA G2/O=AcmePay" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

issue_leaf() {  # name cn
  local name="$1" cn="$2"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha384 \
    -keyout "$PKI_KEY_DIR/$name.key" -out "certs/$name.csr" -subj "/CN=$cn/O=AcmePay" 2>/dev/null
  openssl x509 -req -in "certs/$name.csr" -CA certs/root-ca.crt -CAkey "$PKI_KEY_DIR/root-ca.key" \
    -CAcreateserial -sha384 -days "$LEAF_DAYS" -out "certs/$name.crt" \
    -extfile <(printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n" "$cn") 2>/dev/null
}

# api.acmepay.example: ECDSA P-384 (was RSA-1024)
issue_leaf api-server api.acmepay.example

# vpn.acmepay.example: ECDSA P-384, now signed with ecdsa-with-SHA384 by the G2 root
issue_leaf vpn-gateway vpn.acmepay.example

# Post-quantum pilot root (ML-DSA-65, FIPS 204) -- only when really supported.
if openssl list -signature-algorithms 2>/dev/null | grep -q "ML-DSA-65"; then
  openssl req -x509 -newkey ML-DSA-65 -nodes -days "$ROOT_DAYS" \
    -keyout "$PKI_KEY_DIR/pq-root-ca.key" -out certs/pq-root-ca.crt \
    -subj "/CN=AcmePay Internal Root CA PQ Pilot (ML-DSA-65)/O=AcmePay" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
else
  echo "NOTE: OpenSSL without ML-DSA support; PQ pilot root skipped (see docs/pq-migration.md)" >&2
fi

# Partner token signing key (FIX-004): ECDSA P-384 (ES384). The app loads it from
# ACMEPAY_PARTNER_SIGNING_KEY; the public half is what Partner Bank A must pin.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$PKI_KEY_DIR/partner-signing-ecdsa-p384.key" 2>/dev/null
openssl pkey -in "$PKI_KEY_DIR/partner-signing-ecdsa-p384.key" -pubout -out certs/partner-signing-ecdsa-p384.pub.pem

# Release signing keys (FIX-002): hybrid ECDSA P-384 + ML-DSA-65. Private halves stay in
# $PKI_KEY_DIR (CI loads them from HSM/KMS via RELEASE_SIGNING_KEY[_PQ]); only the public
# halves are published for verifiers (signing/verify_release.sh).
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$PKI_KEY_DIR/release-signing-ecdsa-p384.key" 2>/dev/null
openssl pkey -in "$PKI_KEY_DIR/release-signing-ecdsa-p384.key" -pubout -out certs/release-signing-ecdsa-p384.pub.pem
if openssl list -signature-algorithms 2>/dev/null | grep -q "ML-DSA-65"; then
  openssl genpkey -algorithm ML-DSA-65 -out "$PKI_KEY_DIR/release-signing-mldsa65.key" 2>/dev/null
  openssl pkey -in "$PKI_KEY_DIR/release-signing-mldsa65.key" -pubout -out certs/release-signing-mldsa65.pub.pem
fi

rm -f certs/*.csr certs/*.srl
chmod 644 certs/*.crt certs/*.pub.pem 2>/dev/null || true
echo "certificates written to pki/certs/, private keys to $PKI_KEY_DIR/ (never commit these)"
