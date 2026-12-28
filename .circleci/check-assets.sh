#!/usr/bin/env bash
# Run in the directory containing the release assets.
set -euo pipefail
test "$(wc -l <checksums.txt)" -eq 22
test "$(awk '{print $2}' checksums.txt | sort -u | wc -l)" -eq 22
if grep -Ev '^[0-9a-f]{64}  edgeweir-(node|openresty)[a-zA-Z0-9_.-]+$' checksums.txt; then exit 1; fi
sha256sum --strict -c checksums.txt
for arch in amd64 arm64; do
  rpm=x86_64
  if [[ $arch = arm64 ]]; then rpm=aarch64; fi
  for pkg in edgeweir-openresty edgeweir-openresty-modsecurity; do
    test -s "${pkg}_1.31.1.1-7_${arch}.deb"
    test -s "$pkg-1.31.1.1-7.$rpm.rpm"
  done
  test -s "edgeweir-openresty_1.31.1.1-7_${arch}.sbom.json"
  version=${RELEASE_TAG:-$GITHUB_REF_NAME}
  for file in "edgeweir-node_${version#v}_linux_$arch.tar.gz" \
    "edgeweir-node_${version#v}_$arch.deb" "edgeweir-node-${version#v}-1.$rpm.rpm"; do
    test -s "$file"
    test -s "$file.sbom.json"
  done
done
