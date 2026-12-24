#!/bin/bash
# Verify a release: the Ed25519 signature on SHA256SUMS, then every file in it.
# Exits non-zero if the signature is bad or any file is missing or modified.
#
#   scripts/verify-release.sh PUBLIC_KEY.pem [DIR]     (DIR defaults to dist)
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 PUBLIC_KEY.pem [DIR]" >&2; exit 2; }
pub="$1"; dir="${2:-dist}"
[ -f "$pub" ] || { echo "verify-release: no public key at $pub" >&2; exit 1; }
[ -f "$dir/SHA256SUMS" ]     || { echo "verify-release: $dir/SHA256SUMS missing" >&2; exit 1; }
[ -f "$dir/SHA256SUMS.sig" ] || { echo "verify-release: $dir/SHA256SUMS.sig missing" >&2; exit 1; }

openssl pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null \
  || { echo "verify-release: SIGNATURE INVALID" >&2; exit 1; }
(cd "$dir" && sha256sum --strict -c SHA256SUMS) \
  || { echo "verify-release: CHECKSUM MISMATCH" >&2; exit 1; }
echo "verify-release: OK"
