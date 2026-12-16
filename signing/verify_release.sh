#!/usr/bin/env bash
# Verifies a release signed by sign_release.sh.
# Usage: RELEASE_VERIFY_KEY=classical.pub.pem RELEASE_VERIFY_KEY_PQ=mldsa65.pub.pem \
#          ./verify_release.sh <artifact>
#
# v2 (<artifact>.sigmanifest present): checks SHA-256 and EVERY signature listed
# (hybrid AND - an attacker must break both ECDSA/RSA and ML-DSA). Unknown
# algorithm identifiers are rejected.
# v1 legacy (<artifact>.sig, RSA/SHA-1, no manifest): rejected unless
# RELEASE_ALLOW_LEGACY_V1=1 and RELEASE_LEGACY_VERIFY_KEY is set - only for
# auditing archived releases; the v1 key was exposed and must not be trusted
# for anything new.
set -euo pipefail
ARTIFACT="${1:?usage: verify_release.sh <artifact>}"
MANIFEST="${ARTIFACT}.sigmanifest"
DIR="$(dirname "$ARTIFACT")"

if [ ! -f "$MANIFEST" ]; then
  if [ "${RELEASE_ALLOW_LEGACY_V1:-0}" = "1" ] && [ -f "${ARTIFACT}.sig" ]; then
    : "${RELEASE_LEGACY_VERIFY_KEY:?RELEASE_LEGACY_VERIFY_KEY not set}"
    echo "WARNING: verifying legacy v1 (RSA/SHA-1) signature" >&2
    openssl dgst -sha1 -verify "$RELEASE_LEGACY_VERIFY_KEY" -signature "${ARTIFACT}.sig" "$ARTIFACT" >/dev/null
    echo "OK (legacy v1)"; exit 0
  fi
  echo "FAIL: no v2 signature manifest" >&2; exit 1
fi

head -1 "$MANIFEST" | grep -qx "format acmepay-release-sig/v2" || { echo "FAIL: unknown format" >&2; exit 1; }
want="$(awk '$1=="sha256"{print $2}' "$MANIFEST")"
have="$(sha256sum "$ARTIFACT" | cut -d' ' -f1)"
[ -n "$want" ] && [ "$want" = "$have" ] || { echo "FAIL: sha256 mismatch" >&2; exit 1; }

nsig=0; has_pq=0
while read -r kind alg file; do
  [ "$kind" = "sig" ] || continue
  sig="$DIR/$file"
  case "$alg" in
    ecdsa-p384-sha384)
      openssl dgst -sha384 -verify "${RELEASE_VERIFY_KEY:?RELEASE_VERIFY_KEY not set}" -signature "$sig" "$ARTIFACT" >/dev/null ;;
    rsa*-pss-sha384)
      openssl dgst -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
        -verify "${RELEASE_VERIFY_KEY:?RELEASE_VERIFY_KEY not set}" -signature "$sig" "$ARTIFACT" >/dev/null ;;
    ml-dsa-65)
      openssl pkeyutl -verify -rawin -pubin -inkey "${RELEASE_VERIFY_KEY_PQ:?RELEASE_VERIFY_KEY_PQ not set}" \
        -in "$ARTIFACT" -sigfile "$sig" >/dev/null
      has_pq=1 ;;
    *) echo "FAIL: unsupported algorithm $alg" >&2; exit 1 ;;
  esac
  nsig=$((nsig + 1))
done < "$MANIFEST"

[ "$nsig" -ge 1 ] || { echo "FAIL: no signatures" >&2; exit 1; }
if [ "${RELEASE_REQUIRE_PQ:-1}" = "1" ] && [ "$has_pq" != "1" ]; then
  echo "FAIL: ML-DSA signature required (RELEASE_REQUIRE_PQ=1)" >&2; exit 1
fi
echo "OK (v2, $nsig signature(s))"
