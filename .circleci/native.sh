#!/usr/bin/env bash
set -euo pipefail
export ARCH=$1 VERSION=${RELEASE_TAG#v} COMMIT=$RELEASE_SHA
test "$(dpkg --print-architecture)" = "$ARCH"
test "$(git rev-parse HEAD)" = "$COMMIT"
test "$(git rev-parse "$RELEASE_TAG^{commit}")" = "$COMMIT"
test -n "$IPINFO_TOKEN"
python3 scripts/ci-verify.py circle >/dev/null
export DATE=$(git log -1 --format=%cI) SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
image=ghcr.io/marvinli001/edgeweir-node
dest=out/release-$ARCH
mkdir -p "$dest"
printf '%s' "$GH_TOKEN" | docker login ghcr.io -u marvinli001 --password-stdin
docker buildx bake -f docker-bake.release.hcl --metadata-file out/build.json \
  --set "image.output=type=image,name=$image,push-by-digest=true,name-canonical=true,push=true" \
  --set "image.labels.org.opencontainers.image.created=$DATE" \
  --set "image.labels.org.opencontainers.image.licenses=AGPL-3.0-only AND CC-BY-SA-4.0" \
  --set "image.args.IPINFO_DATE=$COMMIT"
unset IPINFO_TOKEN
digest=$(jq -er '.image["containerimage.digest"]' out/build.json)
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
docker pull "$image@$digest"
docker run --rm --network none --entrypoint /usr/local/bin/edgeweir-node "$image@$digest" version | grep -F "$VERSION"
make openresty-package-sbom ARCH="$ARCH"
mkdir out/runtime
for deb in out/openresty/*.deb; do dpkg-deb -x "$deb" out/runtime; done
(cd out/runtime && sha256sum --quiet -c "../openresty/.$ARCH/packages/tree.sha256")
tree=$PWD/out/runtime/usr/lib/edgeweir-openresty
NGINX_BIN="$tree/nginx/sbin/nginx" LD_LIBRARY_PATH="$tree/lib:$tree/luajit/lib" \
  LUA_PATH="$tree/lualib/?.lua;$tree/lualib/?/init.lua;;" LUA_CPATH="$tree/lualib/?.so;;" \
  bash test/e2e/cache-only.sh
cp out/openresty/*.{deb,rpm,sbom.json} "$dest/"
echo "$digest" > "$dest/digest"
echo "$COMMIT" > "$dest/revision"
