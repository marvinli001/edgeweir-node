#!/usr/bin/env bash
set -euo pipefail
repo=marvinli001/edgeweir-node
image=ghcr.io/$repo
tag=$RELEASE_TAG
version=${tag#v}
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
test "$CIRCLE_PROJECT_USERNAME/$CIRCLE_PROJECT_REPONAME" = "$repo"
test "$(git rev-parse "$tag^{commit}")" = "$RELEASE_SHA"
test "$(gh api "repos/$repo/commits/master" --jq .sha)" = "$RELEASE_SHA"
python3 scripts/ci-verify.py circle >/dev/null
printf '%s' "$GH_TOKEN" | docker login ghcr.io -u marvinli001 --password-stdin
mkdir -p out/openresty
refs=()
for arch in amd64 arm64; do
  dir=out/release-$arch
  test "$(cat "$dir/revision")" = "$RELEASE_SHA"
  hash=$(cat "$dir/digest")
  [[ $hash =~ ^sha256:[0-9a-f]{64}$ ]]
  refs+=("$image@$hash")
  cp "$dir"/*.{deb,rpm,sbom.json} out/openresty/
done
scripts/fetch-ipinfo.sh --require out/geoip
unset IPINFO_TOKEN
go run ./internal/geoip/check out/geoip/ipinfo_lite.mmdb
# The original GitHub workflow identity signs the immutable checksums below.
GITHUB_TOKEN="$GH_TOKEN" goreleaser release --clean --skip=publish,sign
make package-check
(cd dist && bash "$RELEASE_TOOLS/check-assets.sh")
checksums=$(sha256sum dist/checksums.txt | cut -d' ' -f1)
candidate="$image:candidate-$RELEASE_SHA"
docker buildx imagetools create -t "$candidate" "${refs[@]}"
get_digest() { docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | jq -er .digest; }
digest=$(get_digest "$candidate")
docker buildx imagetools inspect "$image@$digest" --raw | jq -e \
  '[.manifests[].platform | select(.os=="linux") | .architecture] | sort == ["amd64","arm64"]'
if gh release view "$tag" --json isDraft >/dev/null 2>&1; then
  test "$(gh release view "$tag" --json isDraft --jq .isDraft)" = true
  test "$(gh release download "$tag" -p checksums.txt -O - | sha256sum | cut -d' ' -f1)" = "$checksums"
else
  gh release create "$tag" --verify-tag --draft --title "$tag" --generate-notes \
    dist/checksums.txt dist/*.{deb,rpm,tar.gz,sbom.json}
fi
bash "$RELEASE_TOOLS/sign.sh" "$tag" "$digest" "$checksums"
test "$(gh api "repos/$repo/commits/master" --jq .sha)" = "$RELEASE_SHA"
test "$(gh release view "$tag" --json isDraft --jq .isDraft)" = true
gh release download "$tag" -D out/signed
(cd out/signed && echo "$checksums  checksums.txt" | sha256sum -c - && bash "$RELEASE_TOOLS/check-assets.sh")
test -s out/signed/checksums.txt.sigstore.json
for t in "$version" "${version%.*}" latest; do
  docker buildx imagetools create -t "$image:$t" "$image@$digest"
  test "$(get_digest "$image:$t")" = "$digest"
done
gh release edit "$tag" --draft=false --latest
test "$(gh api "repos/$repo/releases/latest" --jq .tag_name)" = "$tag"
echo "Released $tag at $digest, checksums SHA256 $checksums"
