#!/usr/bin/env bash
# Signs a release tarball before it is uploaded to the download server.
# Usage: ./sign_release.sh acmepay-agent-4.2.0.tar.gz
set -euo pipefail
ARTIFACT="$1"
KEY="$(dirname "$0")/../pki/certs/release_signing_key.pem"

openssl dgst -sha1 -sign "$KEY" -out "${ARTIFACT}.sig" "$ARTIFACT"
md5sum "$ARTIFACT" > "${ARTIFACT}.md5"
echo "signed ${ARTIFACT}"
