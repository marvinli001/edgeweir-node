#!/usr/bin/env bash
set -euo pipefail
tools=$(mktemp -d)
export RUNNER_TEMP="$tools" GITHUB_PATH="$tools/paths"
ln -s /usr/bin/python3 "$tools/python3"
export PATH="$tools:$tools/go/bin:$PATH"
fetch() {
  curl -fsSL --retry 4 --retry-all-errors --connect-timeout 20 "$1" -o "$tools/$2"
  echo "$3  $tools/$2" | sha256sum -c -
}
sudo apt-get -o Acquire::Retries=4 update -qq
sudo apt-get -o Acquire::Retries=4 install -y --no-install-recommends libarchive-tools jq skopeo
docker buildx create --name edgeweir-ci --driver docker-container --use
docker buildx inspect --bootstrap
git fetch --tags origin
if [[ $(uname -m) = aarch64 ]]; then
  fetch https://github.com/cli/cli/releases/download/v2.104.0/gh_2.104.0_linux_arm64.tar.gz gh.tgz cb34cefc6f4e77b90731374a2b737516bb8f3033c6ca46aa949e5344f68069e3
  tar xzf "$tools/gh.tgz" -C "$tools" --strip-components=2 gh_2.104.0_linux_arm64/bin/gh
  fetch https://github.com/anchore/syft/releases/download/v1.52.0/syft_1.52.0_linux_arm64.tar.gz syft.tgz c46d5e4c28e12aa4c5becfaa343ef1c7f89045b6b895f2c21d471c62db09c706
else
  fetch https://github.com/cli/cli/releases/download/v2.104.0/gh_2.104.0_linux_amd64.tar.gz gh.tgz 98cb101ad87dbbd3f6b2f2bfcbd43197ccd07643140121d8a9cfaa91eadbc24e
  tar xzf "$tools/gh.tgz" -C "$tools" --strip-components=2 gh_2.104.0_linux_amd64/bin/gh
  fetch https://github.com/anchore/syft/releases/download/v1.52.0/syft_1.52.0_linux_amd64.tar.gz syft.tgz caeedb81fb0491615f1ebd1761e4145d41ee86dd2cc7bf80669f9f5ad9d6133d
fi
tar xzf "$tools/syft.tgz" -C "$tools" syft
if [[ $CIRCLE_JOB = acceptance || $CIRCLE_JOB = publish ]]; then
  fetch https://go.dev/dl/go1.27.2.linux-amd64.tar.gz go.tgz ecbadb99091a3f46e31f5f934b068b1864eafa7995211b39eaddf76996045fe5
  tar xzf "$tools/go.tgz" -C "$tools"
  fetch https://github.com/goreleaser/goreleaser/releases/download/v2.18.2/goreleaser_Linux_x86_64.tar.gz goreleaser.tgz 0a96edc9d9bc594e4a41cc4d59467c182062910ab24d9d1f6dd7b667d32606d3
  tar xzf "$tools/goreleaser.tgz" -C "$tools" goreleaser
  test "$(go version | awk '{print $3}')" = go1.27.2
fi
if [[ $CIRCLE_JOB = acceptance ]]; then
  fetch https://github.com/bufbuild/buf/releases/download/v1.73.0/buf-Linux-x86_64 buf 8f2986298ad08f0cc1bf999b9797b7c383adf32d7edf0f73d6f1e1a701baeac1
  chmod +x "$tools/buf"
fi
printf 'export PATH=%q:$PATH\n' "$tools:$tools/go/bin" >> "$BASH_ENV"
if [[ $CIRCLE_JOB != acceptance ]]; then
  tag=${CIRCLE_TAG:-${CIRCLE_BRANCH#ci/release-}}
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
  sha=$(git rev-parse "$tag^{commit}")
  test "$(gh api repos/marvinli001/edgeweir-node/commits/master --jq .sha)" = "$sha"
  # A CI-only repair branch may retry a tag. Always build the original, accepted tree.
  git diff --exit-code "$sha" "$CIRCLE_SHA1" -- . ':!.circleci'
  cp -r .circleci "$tools/release"
  git checkout --detach "$sha"
  printf 'export RELEASE_SHA=%q RELEASE_TAG=%q RELEASE_TOOLS=%q\n' "$sha" "$tag" "$tools/release" >> "$BASH_ENV"
fi
