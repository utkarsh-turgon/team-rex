#!/usr/bin/env bash
# Creates the certificates and keys the services use. Run from the pki/ folder.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs

# Internal root CA, signed with SHA-1
openssl req -x509 -newkey rsa:2048 -nodes -sha1 -days 7300 \
  -keyout certs/root-ca.key -out certs/root-ca.crt \
  -subj "/CN=AcmePay Internal Root CA/O=AcmePay" 2>/dev/null

# api.acmepay.example: 1024-bit RSA key
openssl req -newkey rsa:1024 -nodes -keyout certs/api-server.key \
  -out certs/api-server.csr -subj "/CN=api.acmepay.example/O=AcmePay" 2>/dev/null
openssl x509 -req -in certs/api-server.csr -CA certs/root-ca.crt -CAkey certs/root-ca.key \
  -CAcreateserial -sha256 -days 825 -out certs/api-server.crt 2>/dev/null

# vpn.acmepay.example: ECDSA P-256
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout certs/vpn-gateway.key \
  -out certs/vpn-gateway.csr -subj "/CN=vpn.acmepay.example/O=AcmePay" 2>/dev/null
openssl x509 -req -in certs/vpn-gateway.csr -CA certs/root-ca.crt -CAkey certs/root-ca.key \
  -CAcreateserial -sha256 -days 825 -out certs/vpn-gateway.crt 2>/dev/null

# Partner token signing key, RSA 1024
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out certs/partner_signing_key.pem 2>/dev/null

# Release signing key, RSA 2048
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out certs/release_signing_key.pem 2>/dev/null

rm -f certs/*.csr certs/*.srl
echo "certificates written to pki/certs/"
