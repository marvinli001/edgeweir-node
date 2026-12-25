#!/usr/bin/env bash
# Run inside a heavy-lock job in an isolated test network namespace/container.
# NGX_TESTS is an extracted nginx-tests checkout. CONNECTOR is the verified
# release source tree. Tests create their own synthetic origins and rules.
set -euo pipefail

nginx=${1:?usage: upstream-native.sh NGINX MODULE CONNECTOR NGX_TESTS}
module=${2:?}
connector=${3:?}
nginx_tests=${4:?}
suite=$(mktemp -d)
trap 'code=$?; if [ "$code" -ne 0 ] && [ -n "${NATIVE_TEST_EVIDENCE:-}" ]; then
    mkdir -p "$NATIVE_TEST_EVIDENCE"
    cp -a "$suite/." "$NATIVE_TEST_EVIDENCE/"
fi; rm -r "$suite"' EXIT
cp -a "$nginx_tests/lib" "$suite/"
cp "$connector/tests/"*.t "$suite/"
cp "$(dirname "$0")/waf-early-hints-ffi.t" "$suite/"
# nginx-tests recognizes only the nginx brand in -V and the stock error page.
# Accept OpenResty's actual brand in these two fixture assertions.
perl -pi -e 's{nginx version: nginx/}{nginx version: (?:nginx|openresty)/}g' \
    "$suite/lib/Test/Nginx.pm"
perl -pi -e 's{<center>nginx}{<center>(?:nginx|openresty)}g' \
    "$suite/modsecurity-error-page-redirect.t"
# The response can finish before the logging phase appends the audit record.
# Keep the exact count assertion and wait for that record before reading it.
perl -0777 -pi -e 's/^my \@audit =/for (1 .. 200) {\n\tlast if \$t->read_file("audit.log") =~ \/\\[id "51"\\]\/;\n\tselect undef, undef, undef, 0.01;\n}\nmy \@audit =/m' \
    "$suite/modsecurity-redirect-location-rules.t"
export TEST_NGINX_BINARY="$nginx"
export TEST_NGINX_GLOBALS="load_module $module;"
export TEST_NGINX_LEAVE=1
mkdir "$suite/tmp"
export TMPDIR="$suite/tmp"
cd "$suite"
prove -v \
    modsecurity-request-body.t \
    modsecurity-request-body-limit-reject.t \
    modsecurity-request-body-error.t \
    modsecurity-limits.t \
    modsecurity-scoring.t \
    modsecurity-config-merge.t \
    modsecurity-audit-log-once.t \
    modsecurity-audit-status.t \
    modsecurity-config-auditlog.t \
    modsecurity-response-redirect.t \
    modsecurity-redirect-location-rules.t \
    modsecurity-denied-request-served-again.t \
    modsecurity-error-page.t \
    modsecurity-error-page-rejected.t \
    modsecurity-error-page-redirect.t \
    modsecurity-response-body-deny.t \
    modsecurity-response-body-subrequest.t \
    modsecurity-response-body-after-last-buf-deny.t \
    modsecurity-response-encoding.t \
    modsecurity-response-encoding-static.t \
    modsecurity-response-range.t \
    modsecurity-response-range-slice.t \
    modsecurity-early-hints.t \
    modsecurity-early-hints-h2.t \
    waf-early-hints-ffi.t
