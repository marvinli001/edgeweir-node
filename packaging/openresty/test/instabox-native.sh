#!/usr/bin/env bash
# Functional build on the box's host toolchain. Release ABI checks still run
# through the AlmaLinux Dockerfile; this runner does not replace those checks.
set -euo pipefail

source_root=${1:?usage: instabox-native.sh SOURCE_ROOT WORK_DIR [--resume-openresty]}
work=${2:?usage: instabox-native.sh SOURCE_ROOT WORK_DIR [--resume-openresty]}
case ${3:-} in
    '') steps=(10-deps 20-modsecurity 30-openresty) ;;
    --resume-openresty)
        test -f "$work/prefix/lib/libmodsecurity.so.3"
        test -d "$work/build/src/openresty-1.31.1.1"
        steps=(30-openresty)
        ;;
    *) printf 'unknown option %s\n' "$3" >&2; exit 2 ;;
esac
package="$source_root/packaging/openresty"
mkdir -p "$work/build/steps" "$work/build/keys" "$work/build/tests"
cp "$package/sources.lock" "$work/build/"
cp "$package/keys/"* "$work/build/keys/"
cp -a "$package/patches" "$work/build/"
cp "$package/test/"waf-*.py "$work/build/tests/"
for step in "$package/build/"*.sh; do
    sed -e "s|/build|$work/build|g" -e "s|/out|$work/out|g" \
        -e "s|/usr/lib/edgeweir-openresty|$work/prefix|g" \
        -e "s|/usr/share/doc/edgeweir-openresty|$work/doc|g" \
        -e "s|/usr/share/edgeweir-openresty|$work/share|g" \
        "$step" >"$work/build/steps/$(basename "$step")"
done
# The box has gpg but no gpgv or gpg-agent. Verification still uses the pinned
# public key and the same VALIDSIG fingerprint check as the release fetcher.
sed 's/status=$(gpgv /status=$(gpg --batch --no-autostart --no-default-keyring --verify /' \
    "$package/fetch.sh" >"$work/fetch.sh"
if [ -z "${3:-}" ] && ! command -v cmake >/dev/null; then
    version=3.31.6
    asset="cmake-$version-linux-x86_64.tar.gz"
    url="https://github.com/Kitware/CMake/releases/download/v$version"
    curl -fsSL --retry 3 "$url/$asset" -o "$work/$asset"
    curl -fsSL --retry 3 "$url/cmake-$version-SHA-256.txt" -o "$work/cmake.sha256"
    (cd "$work"; grep "  $asset\$" cmake.sha256 | sha256sum -c -)
    tar -xf "$work/$asset" -C "$work"
    cmake_bin="$work/cmake-$version-linux-x86_64/bin"
    for step in "$work/build/steps/"*.sh; do
        sed -i "s|cmake |$cmake_bin/cmake |g" "$step"
    done
fi
if [ -z "${3:-}" ]; then
    bash "$work/fetch.sh" "$work/build/sources.lock" "$work/build/keys" "$work/build/dl"
fi
# OpenResty's configure requires can_run("ldconfig") and has no path option.
# Reuse the existing search directory without changing the environment.
ldconfig_link=
trap 'if [ -n "$ldconfig_link" ]; then rm "$ldconfig_link"; fi' EXIT
if ! command -v ldconfig >/dev/null; then
    test -x /usr/sbin/ldconfig
    case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *) printf 'ldconfig needs an existing searchable directory\n' >&2; exit 1 ;;
    esac
    ln -s /usr/sbin/ldconfig "$HOME/.local/bin/ldconfig"
    ldconfig_link="$HOME/.local/bin/ldconfig"
fi
for step in "${steps[@]}"; do
    printf 'START %s %s\n' "$step" "$(date -u +%FT%TZ)"
    JOBS=2 bash "$work/build/steps/$step.sh"
    printf 'END %s exit=0 %s\n' "$step" "$(date -u +%FT%TZ)"
done
bash "$package/test/verify-native.sh" "$source_root" "$work"
