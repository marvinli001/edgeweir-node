#!/usr/bin/env bash
# Run under heavy.lock. Reuse a copied host-only prefix, never a live prefix.
set -euo pipefail
source_root=${1:?usage: instabox-range-module.sh SOURCE_ROOT WORK_DIR}
work=${2:?}
package="$source_root/packaging/openresty"
test -x "$work/prefix/nginx/sbin/nginx"
test -f "$work/prefix/lib/libmodsecurity.so.3.0.19"
mkdir -p "$work/build/steps" "$work/build/keys" "$work/build/deps/lib" \
    "$work/build/modsec/include" "$work/build/src" "$work/tmp"
cp "$package/sources.lock" "$work/build/"
cp "$package/keys/"* "$work/build/keys/"
awk '$1 ~ /^(epoch|openresty|pcre2|zlib|modsecurity|modsecurity-nginx)$/' \
    "$package/sources.lock" >"$work/build/module-sources.lock"
sed 's/status=$(gpgv /status=$(gpg --batch --no-autostart --no-default-keyring --verify /' \
    "$package/fetch.sh" >"$work/fetch.sh"
TMPDIR="$work/tmp" bash "$work/fetch.sh" "$work/build/module-sources.lock" \
    "$work/build/keys" "$work/build/dl"
rm -r "$work/build/src"
mkdir "$work/build/src"
for archive in "$work/build/dl/"*.tar.*; do
    case "$archive" in *.sig) continue ;; esac
    tar -xf "$archive" -C "$work/build/src"
done
connector="$work/build/src/ModSecurity-nginx-v1.0.6"
nginx_src="$work/build/src/openresty-1.31.1.1/bundle/nginx-1.31.1"
for patch in nginx-CVE-2026-121810 nginx-CVE-2026-123007 \
    nginx-CVE-2026-123633 nginx-nogroup nginx-upstream-proxy-protocol nginx-early-hints-ffi nginx-cache-only; do
    patch -d "$nginx_src" -p1 --fuzz=0 --batch --forward <"$package/patches/$patch.patch"
done
for patch in modsecurity-nginx-log-vars modsecurity-nginx-response-body-range; do
    patch -d "$connector" -p1 --fuzz=0 --batch --forward \
        <"$package/patches/$patch.patch"
done
cp -a "$work/build/src/modsecurity-v3.0.19/headers/modsecurity" \
    "$work/build/modsec/include/"
for step in common 30-openresty; do
    sed -e "s|/build|$work/build|g" -e "s|/out|$work/out|g" \
        -e "s|/usr/lib/edgeweir-openresty|$work/prefix|g" \
        "$package/build/$step.sh" >"$work/build/steps/$step.sh"
done
# Only the connector is rebuilt. Configure reads the pinned PCRE2 source;
# Its build dependencies stay in this work tree; the host-only nginx and
# libmodsecurity in the copied prefix are retained.
sed -i "s|--with-pcre-jit|--with-pcre=$work/build/src/pcre2-10.49 --with-pcre-jit|" \
    "$work/build/steps/30-openresty.sh"
sed -i "s|--with-threads|--with-zlib=$work/build/src/zlib-1.3.2 --with-threads|" \
    "$work/build/steps/30-openresty.sh"
JOBS=2 bash "$work/build/steps/30-openresty.sh" --module-only
printf 'module-only build exit=0; existing host-only nginx/libmodsecurity retained\n'
