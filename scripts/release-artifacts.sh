#!/bin/bash
# Produce dist/SHA256SUMS and dist/sbom.cdx.json (CycloneDX 1.5).
#
#   scripts/release-artifacts.sh VERSION COMMIT DIST BINARY...
#
# SHA256SUMS covers every package in DIST (*.deb, *.rpm) plus the SBOM.
# The SBOM is built from `go version -m` of the given Go binaries (plain Go,
# scripts/gen-sbom). Signing is separate and uses an operator-supplied key:
# scripts/sign-release.sh. This repo generates and stores no keys.
set -euo pipefail

[ $# -ge 4 ] || { echo "usage: $0 VERSION COMMIT DIST BINARY..." >&2; exit 2; }
version="$1"; commit="$2"; dist="$3"; shift 3
root="$(cd "$(dirname "$0")/.." && pwd)"

mkdir -p "$dist"
(cd "$root" && go run ./scripts/gen-sbom -version "$version" -commit "$commit" "$@") > "$dist/sbom.cdx.json"

cd "$dist"
shopt -s nullglob
files=(*.deb *.rpm sbom.cdx.json)
if [ "${#files[@]}" -lt 2 ]; then
  echo "release-artifacts: no .deb/.rpm in $dist (run make deb / make rpm first)" >&2
  exit 1
fi
sha256sum "${files[@]}" > SHA256SUMS
echo "release-artifacts: wrote $dist/SHA256SUMS and $dist/sbom.cdx.json"
cat SHA256SUMS
