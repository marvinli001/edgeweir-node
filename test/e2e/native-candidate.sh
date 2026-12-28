#!/usr/bin/env bash
# Usage: from a clean archive, under heavy.lock, on the target Linux machine.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/../.."
arch=${1:?amd64 or arm64}
previous=${2:?absolute path to verified previous OpenResty tree}
case $(uname -s)-$(uname -m)-$arch in
  Linux-x86_64-amd64|Linux-aarch64-arm64) ;;
  *) echo "native Linux host required" >&2; exit 1 ;;
esac
[[ $(go env GOHOSTARCH) == "$arch" && $(go env GOARCH) == "$arch" ]]
: "${VERSION:?explicit candidate semver}" "${COMMIT:?source commit}" "${DATE:?commit date}"
out=$PWD/out/native-$arch
mkdir -p out
mkdir "$out"
go mod verify
make build
make openresty-packages ARCH="$arch" OPENRESTY_OUT="$out/build"
mkdir -p "$out/runtime/packages"
cp -r bin/edgeweir-node lua LICENSE NOTICE "$out/runtime/"
cp "$out"/build/*.{deb,rpm,json} "$out/runtime/packages/"
cp "$out/build/.$arch/packages/tree.sha256" "$out/runtime/packages/"
(
  cd "$out/runtime"
  for pkg in packages/*.deb; do dpkg-deb -x "$pkg" .; done
  printf "%s %s %s\n" "$COMMIT" "$VERSION" "$DATE" >REVISION
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS
  tar czf "$out/node-linux-$arch.tar.gz" .
)
sha256sum "$out/node-linux-$arch.tar.gz"
sudo -n unshare --net bash -ec '
  PATH=/usr/sbin:$PATH
  ip link set lo up
  exec runuser -u "$1" -- bash "$PWD/test/e2e/native-node.sh" "$2" "$3"
' bash "$(id -un)" "$out/runtime" "$previous"
sudo -n systemd-run --quiet --wait --collect --pipe -p PrivateMounts=yes -p Delegate=yes \
  -p DelegateSubgroup=agent -p RuntimeMaxSec=45 --working-directory="$PWD" \
  --setenv=NODE_BIN="$out/runtime/edgeweir-node" /bin/bash "$PWD/test/e2e/sidecar-isolation.sh"

image=edgeweir-node:native-$arch-${COMMIT:0:12}
cg=/sys/fs/cgroup/ewn-native-$$
if docker image inspect "$image" >/dev/null 2>&1; then
  echo "refusing to replace existing image $image" >&2
  exit 1
fi
sudo -n mkdir "$cg"
cleanup(){
  docker image rm "$image" >/dev/null 2>&1 || true
  sudo -n rmdir "$cg"
}
trap cleanup EXIT
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$out/site-probe" ./test/e2e/site-sidecar
docker build --platform "linux/$arch" --build-arg VERSION --build-arg COMMIT --build-arg DATE -t "$image" .
docker run --rm --network none --entrypoint sh "$image" -ec '
  edgeweir-node version
  test "$(stat -c %a /usr/share/doc/edgeweir-node/THIRD-PARTY-NOTICES)" = 644
  sha256sum /usr/share/doc/edgeweir-node/THIRD-PARTY-NOTICES
  cat /usr/share/doc/edgeweir-openresty/VERSION
'
sudo -n env SIDECAR_TEST_ROOT="$cg" DOCKER_HOST="${DOCKER_HOST:-unix:///var/run/docker.sock}" \
  bash test/e2e/site-sidecar.sh "$image" "$out/site-probe"
