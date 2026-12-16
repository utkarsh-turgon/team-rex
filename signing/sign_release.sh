#!/usr/bin/env bash
# Signs a release tarball before it is uploaded to the download server.
# Usage: RELEASE_SIGNING_KEY=/path/classical.pem RELEASE_SIGNING_KEY_PQ=/path/mldsa65.pem \
#          ./sign_release.sh acmepay-agent-4.2.0.tar.gz
#
# Release signature format v2 (FIX-002), crypto-agile and hybrid:
#   <artifact>.sha256        SHA-256 checksum (sha256sum format; replaces .md5)
#   <artifact>.sig.classical ECDSA P-384/SHA-384 (or RSA-PSS/SHA-384, RSA >= 3072)
#   <artifact>.sig.mldsa     ML-DSA-65 (FIPS 204) signature over the artifact
#   <artifact>.sigmanifest   format version + algorithm identifiers + files
# Verifiers (signing/verify_release.sh) require ALL listed signatures to verify.
#
# Keys are never read from the repository. They come from the environment
# (in CI: paths to HSM/KMS-backed key material). Missing key => fail closed.
# RELEASE_ALLOW_CLASSICAL_ONLY=1 permits signing without the ML-DSA leg ONLY
# when the local OpenSSL has no ML-DSA support (recorded in the manifest).
set -euo pipefail
ARTIFACT="${1:?usage: sign_release.sh <artifact>}"
: "${RELEASE_SIGNING_KEY:?RELEASE_SIGNING_KEY (classical signing key path) is not set - refusing to sign}"
[ -r "$RELEASE_SIGNING_KEY" ] || { echo "cannot read RELEASE_SIGNING_KEY" >&2; exit 1; }

key_text="$(openssl pkey -in "$RELEASE_SIGNING_KEY" -noout -text 2>/dev/null)"
if grep -q "secp384r1\|P-384" <<<"$key_text"; then
  CLASSICAL_ALG="ecdsa-p384-sha384"
  openssl dgst -sha384 -sign "$RELEASE_SIGNING_KEY" -out "${ARTIFACT}.sig.classical" "$ARTIFACT"
elif bits=$(grep -oE "Private-Key: \(([0-9]+) bit" <<<"$key_text" | grep -oE "[0-9]+") && \
     grep -q "modulus" <<<"$key_text" && [ "$bits" -ge 3072 ]; then
  CLASSICAL_ALG="rsa${bits}-pss-sha384"
  openssl dgst -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
    -sign "$RELEASE_SIGNING_KEY" -out "${ARTIFACT}.sig.classical" "$ARTIFACT"
else
  echo "RELEASE_SIGNING_KEY must be ECDSA P-384 or RSA >= 3072" >&2; exit 1
fi

PQ_LINE=""
if openssl list -signature-algorithms 2>/dev/null | grep -q "ML-DSA-65"; then
  : "${RELEASE_SIGNING_KEY_PQ:?RELEASE_SIGNING_KEY_PQ (ML-DSA-65 key path) is not set - refusing to sign}"
  openssl pkeyutl -sign -rawin -inkey "$RELEASE_SIGNING_KEY_PQ" -in "$ARTIFACT" -out "${ARTIFACT}.sig.mldsa"
  PQ_LINE="sig ml-dsa-65 $(basename "${ARTIFACT}").sig.mldsa"
elif [ "${RELEASE_ALLOW_CLASSICAL_ONLY:-0}" = "1" ]; then
  echo "WARNING: OpenSSL lacks ML-DSA; producing classical-only signature" >&2
else
  echo "OpenSSL lacks ML-DSA and RELEASE_ALLOW_CLASSICAL_ONLY!=1 - refusing" >&2; exit 1
fi

( cd "$(dirname "$ARTIFACT")" && sha256sum "$(basename "$ARTIFACT")" ) > "${ARTIFACT}.sha256"
{
  echo "format acmepay-release-sig/v2"
  echo "sha256 $(cut -d' ' -f1 "${ARTIFACT}.sha256")"
  echo "sig ${CLASSICAL_ALG} $(basename "${ARTIFACT}").sig.classical"
  if [ -n "$PQ_LINE" ]; then echo "$PQ_LINE"; fi
} > "${ARTIFACT}.sigmanifest"
echo "signed ${ARTIFACT} (v2: ${CLASSICAL_ALG}${PQ_LINE:+ + ml-dsa-65})"
