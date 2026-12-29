#!/usr/bin/env bash
# Container smoke test for edgeweir-node:
#   1. the node container serves 404 unknown-host before enrollment;
#   2. `docker compose exec node edgeweir-node enroll ...` while `run` is
#      running switches the node to mTLS and applies revision 1; OpenResty
#      runs under the supervisor and keeps running when the agent restarts;
#   3. demo.test is proxied to the whoami origin: first MISS, then HIT;
#   4. origin address policy: special-purpose literals and DNS answers
#      outside the allow list get 502, CDN-Loop is appended and loops get
#      508;
#   5. origin HTTPS verification uses the origin's name (SNI): trusted CA +
#      matching name 200, wrong name 502;
#   6. dynamic bans: a site ban answers 403 ip-banned on that site only, a
#      platform ban on every site, unbanning restores access (the node has
#      no NET_ADMIN here: bans stay at the edge layer);
#   7. challenges: Under Attack with cookie302 (302 + pass, bound to the
#      client), js and pow (token redeemed once at /.edgeweir/challenge/verify,
#      303 + pass), 403 for other methods without a pass, the reserved
#      prefix never reaches the origin;
#   8. CC: an address over its rate is banned and reported, the site level
#      rises under load (edgeweir-node security shows it), stays through a
#      threshold change and starts from normal after the policy was off;
#   9. compression: one coding per response by q-value (zstd > br > gzip)
#      from one cached identity object, curl --compressed decodes each;
#  10. OWASP CRS: detect logs without blocking, block answers 403 for the
#      CRS test payloads (cache hits included), excluded rules stay quiet,
#      sites without CRS are unaffected, matched rules reach the logs;
#  11. Cache-Tag: hidden unless the site keeps it (cache hits included), a
#      tag purge through the control socket moves tagged objects only, also
#      when only a slice subrequest or a background update saw the tag;
#      stale-if-error after one origin attempt; request ids; error pages
#      (built-in, site and platform pages, offline and unknown hosts,
#      origin failures, intercepted origin errors, CRS blocks, bans,
#      requests nginx refuses, CRS 400s, HEAD); session affinity;
#  12. tasks from the console: purges by Cache-Tag and by host, a sitemap
#      prefetch (gzipped index, both device variants); an active health
#      check takes a failing origin out of rotation and brings it back;
#  13. rules-v2: a dynamic redirect with query edits, bulk redirects, a
#      rewrite to another origin group with its own Host, a port override,
#      config rules (read timeout, sampled log, WebSocket, Under Attack),
#      a cache rule condition with a browser TTL, compression rules and
#      config gzip=false on a cached object; rules-v3: computed request
#      headers (skipped and logged once when invalid), response header
#      lines added with append, the cache status, a User-Agent wildcard, a
#      Cookie block with {{time}} and {{path}} in its page, a 303 with a
#      computed query parameter and a redirect to a query parameter;
#  13b. site-content-v1 and cache-zone-v1: Set-Cookie of cached responses
#      only on the fetched one, excluded cache key parameters, charset, body
#      limits, gzip level and largest length, PURGE, error page classes and
#      redirects, X-Cache, maintenance, origin tries, the node's own cache
#      size and the cache usage in heartbeats;
#  14. HTTP/2 to origins (h2c, h2 over TLS, request bodies, WebSocket
#      still HTTP/1.1, no fallback, health probes over HTTP/2) and gRPC end
#      to end (unary, bidirectional streaming, error trailers, past the CRS,
#      421 for h2c to a site without gRPC);
#  15. a new site reserves its partition; later existing-site changes stay hot;
#  16. probes: GET /.edgeweir/health answers 200 ok for any Host on HTTP,
#      PROXY protocol and HTTPS (the health certificate for SNI
#      health.edgeweir.invalid and without SNI, nothing but the health path
#      on such connections), ahead of loops, bans and challenges; the node
#      probes its peer (never itself) while the console lets it, and
#      `edgeweir-node probe` enrolls and reports; heartbeats carry host
#      metrics;
#  17. layer-4 applications: TCP and UDP echo through the node's stream
#      servers, PROXY protocol v1 and v2 headers seen by the origin
#      (nginx's own, and the relay passing on the client's address from
#      the header it received), a block list and a connection limit
#      refuse, a dead origin is retried past and held down, a long TCP
#      connection survives the reload that adds a port, an origin change
#      applies without a reload (E2E_STATS=1: their minute statistics);
#  18. restarting the container serves the last-known-good config.
# (After 17: G10 suffix and pattern domains, unknown host handling and
# scan protection; G11 several certificates per site chosen by the
# ClientHello, client certificates, TLS session resumption, ticket key
# rotation and no early data; G12 Basic, signed URLs A-D and forward
# authentication over HTTP and HTTPS; G13 site block and allow lists, CORS
# preflights at the edge, hotlink protection, user agents, security
# headers and WebSocket origins; G14 the ban, respond, close and skip
# actions, CRS exclusions by path and target and the config rules' CRS
# mode, request body fields (in memory and from nginx's temporary file,
# truncated over the limit), access log lines of log rules, rate limit
# bans, challenge page texts, challenge failure bans and crawler claims
# DNS does not back; G16 access log fields and options, blocked requests
# logged whatever the sample rate, the live view and the statistics
# dimensions; then the base configuration again; G18 WebP / AVIF variants
# by Accept, cached once each, the original over the limits, purges of
# every variant and the saved bytes.)
# Set E2E_KEEP=1 to keep the stack running afterwards; E2E_NODE_IMAGE names
# the node image (default edgeweir-node:e2e-smoke).
set -euo pipefail
cd "$(dirname "$0")"

NODE="http://127.0.0.1:${E2E_NODE_PORT:-28080}"
# content.test's PURGE key (test/e2e/fakeconsole/content.go).
PURGE_KEY=e2e-purge-key-0123456789
HELPER="http://127.0.0.1:${E2E_HELPER_PORT:-28090}"
# COMPOSE_PROJECT_NAME (if set) takes precedence over the file's name.
compose() { docker compose -f compose.yml "$@"; }

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- node logs ---"
    compose logs --no-color --tail=200 node || true
    echo "--- console logs ---"
    compose logs --no-color --tail=50 console || true
  fi
  [ -n "${TMPDIR_E2E:-}" ] && rm -rf "$TMPDIR_E2E"
  if [ "${E2E_KEEP:-0}" != "1" ]; then
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT
TMPDIR_E2E=$(mktemp -d)

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

wait_for() { # description, command... (WAIT_SECS overrides the 90s timeout)
  local what=$1; shift
  for _ in $(seq 1 "${WAIT_SECS:-90}"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "timed out waiting for $what"
}

x_cache() { # host -> value of X-Cache
  curl -s -o /dev/null -D - -H "Host: $1" "$NODE/" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache"{print $2}'
}
status_code() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $1" "$NODE/"; }
x_cache_path() { # host path -> value of X-Cache
  curl -s -o /dev/null -D - -H "Host: $1" "$NODE$2" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache"{print $2}'
}
applied_is() { [ "$(curl -fsS "$HELPER/applied")" = "$1" ]; }
# control METHOD PATH [BODY]: the node's control API (unix socket), through
# perl in the node container (the image has no curl).
control() {
  compose exec -T node perl -MIO::Socket::UNIX -e '
    my ($m, $p, $b) = @ARGV; $b = "" unless defined $b;
    my $s = IO::Socket::UNIX->new(Peer => "/run/edgeweir-node/control.sock") or die "control socket: $!";
    print $s "$m $p HTTP/1.0\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: " . length($b) . "\r\n\r\n$b";
    local $/; my $r = <$s>; $r =~ s/^.*?\r\n\r\n//s; print $r;' "$@"
}

if [ "${E2E_SKIP_BUILD:-0}" = "1" ]; then
  compose up -d --no-build --quiet-pull
else
  compose up -d --build --quiet-pull
fi
wait_for "fake console" curl -fsS "$HELPER/pin"
wait_for "node data plane" sh -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' $NODE/)\" = 404 ]"

code=$(status_code demo.test)
[ "$code" = 404 ] || fail "before enrollment: demo.test returned $code, want 404"
hdr=$(curl -s -o /dev/null -D - -H 'Host: demo.test' "$NODE/" | tr -d '\r' | grep -i '^x-edgeweir-error:' || true)
[ "$hdr" = "X-Edgeweir-Error: unknown-host" ] || fail "missing X-Edgeweir-Error header: '$hdr'"
pass "404 unknown-host before enrollment"

PIN=$(curl -fsS "$HELPER/pin")
TOKEN=$(curl -fsS "$HELPER/token")
compose exec -T node edgeweir-node enroll --server https://console:8443 --token "$TOKEN" --ca-sha256 "$PIN"
pass "enrolled while run is running"

wait_for "revision 1 applied" applied_is "1 APPLY_STATE_APPLIED"
compose logs node | grep "switched to mTLS channel node_id=node-e2e" >/dev/null || fail "no 'switched to mTLS channel' log line"
pass "revision 1 applied and reported over mTLS"

# OpenResty runs under the supervisor (PID 1), not the agent: an agent that
# stops (an upgrade, a crash) leaves it serving.
proc_pid() { # cmdline regex -> pid and parent pid of the first match
  compose exec -T node perl -e 'for my $d (glob "/proc/[0-9]*") { open my $f, "<", "$d/cmdline" or next; my $c = <$f> // "";
    next unless $c =~ /$ARGV[0]/; open my $s, "<", "$d/status" or next; my ($pp) = map { /^PPid:\s+(\d+)/ ? $1 : () } <$s>;
    $d =~ s{.*/}{}; print "$d $pp\n"; last }' "$1"
}
compose logs node | grep "OpenResty runs under the supervisor" >/dev/null || fail "the agent runs OpenResty itself"
read -r master master_parent <<<"$(proc_pid '^nginx: master')"
[ "$master_parent" = 1 ] || fail "nginx master $master has parent $master_parent, want the supervisor (1)"
read -r agent _ <<<"$(proc_pid '^\S*edgeweir-node\0run')"
compose exec -T node perl -e 'kill "TERM", $ARGV[0] or die "kill: $!"' "$agent"
agent_back() { [ "$(compose logs node | grep -c 'supervisor started node')" -ge 2 ] && applied_is "1 APPLY_STATE_APPLIED"; }
WAIT_SECS=30 wait_for "agent restarted by the supervisor" agent_back
# The agent's apply reloads nginx: a worker it just forked still carries the
# master's title for a moment (and /proc/1xx sorts before /proc/33), so the
# master is the match whose parent is the supervisor.
same_master() { local pid parent; read -r pid parent <<<"$(proc_pid '^nginx: master')"; [ "$parent" = 1 ] && [ "$pid" = "$master" ]; }
WAIT_SECS=10 wait_for "nginx master $master to keep running when the agent restarted" same_master
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: demo.test' "$NODE/e2e-agent-restart")
[ "$code" = 200 ] || fail "demo.test after the agent restarted: $code"
pass "OpenResty runs under the supervisor and keeps serving while the agent restarts"

# Probe a different path so that "/" is still uncached below.
wait_for "demo.test routed" sh -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: demo.test' $NODE/e2e-probe)\" = 200 ]"
first=$(x_cache demo.test)
second=$(x_cache demo.test)
[ "$first" = MISS ] || fail "first request X-Cache=$first, want MISS"
[ "$second" = HIT ] || fail "second request X-Cache=$second, want HIT"
curl -fsS -H 'Host: demo.test' "$NODE/" | grep "Hostname:" >/dev/null || fail "response is not from the whoami origin"
pass "demo.test: MISS then HIT, served by the origin"

# whoami echoes the request headers it received: no X-Edgeweir-* header
# may reach the origin, even behind 150 other headers.
pad=()
for i in $(seq 1 150); do pad+=(-H "X-Pad-$i: v"); done
echoed=$(curl -fsS -H 'Host: demo.test' "${pad[@]}" -H 'X-Edgeweir-Site: site-other' \
  -H 'X-Edgeweir-TTL: 99999' -H 'X-Edgeweir-Injected: evil' "$NODE/spoof")
echo "$echoed" | grep "X-Pad-150" >/dev/null || fail "origin did not receive the request"
if echo "$echoed" | grep -i "x-edgeweir" >/dev/null; then fail "internal headers reached the origin"; fi
pass "client-supplied X-Edgeweir-* headers never reach the origin"

# PROXY protocol listener: origins see the client address from the PROXY
# header, not the load balancer's.
pp_request() { # [host [client address [path [extra header line]]]]
  exec 3<>"/dev/tcp/127.0.0.1/${E2E_PP_PORT:-28081}"
  printf 'PROXY TCP4 %s 10.0.0.1 40000 8081\r\nGET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n' \
    "${2:-198.51.100.23}" "${3:-/pp}" "${1:-demo.test}" "${4:+$4$'\r\n'}" >&3
  cat <&3
  exec 3<&-
}
echoed=$(pp_request | tr -d '\r')
echo "$echoed" | grep -qi "^X-Real-Ip: 198.51.100.23$" || fail "origin did not see the PROXY protocol client address: $(echo "$echoed" | grep -i -e x-real-ip -e x-forwarded-for)"
# X-Forwarded-For carries the received chain followed by the TCP peer (the
# load balancer), not the client address again (G9, client-ip-v1).
xff=$(echo "$echoed" | sed -n 's/^X-Forwarded-For: //Ip')
[[ "$xff" =~ ^[0-9.]+$ && "$xff" != 198.51.100.23 ]] || fail "X-Forwarded-For is not the TCP peer: $xff"
pass "PROXY protocol client address reaches the origin"

# G9 (edge-ports-v1, client-ip-v1, l4-v2): ports.test only on the extra
# port 8082, p80.test only on 80, sites without ports on every listener;
# ip.peer is the TCP peer behind the PROXY protocol, which X-Forwarded-For
# appends to the received chain; a layer-4 port range reaches the origin on
# the port the connection arrived on.
EXTRA="http://127.0.0.1:${E2E_EXTRA_PORT:-28082}"
port_status() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $2" "$1/"; }
[ "$(port_status "$EXTRA" ports.test)" = 200 ] || fail "ports.test is not served on 8082"
[ "$(port_status "$NODE" ports.test)" = 404 ] || fail "ports.test is served on 80"
[ "$(port_status "$NODE" p80.test)" = 200 ] || fail "p80.test is not served on 80"
[ "$(port_status "$EXTRA" p80.test)" = 404 ] || fail "p80.test is served on 8082"
[ "$(port_status "$EXTRA" demo.test)" = 200 ] || fail "a site without ports is not served on 8082"
grep -q 'unknown-host' <<<"$(curl -s -D - -o /dev/null -H 'Host: ports.test' "$NODE/" | tr -d '\r')" || fail "a site on another port is not answered like an unknown host"
echoed=$(pp_request peer.test 198.51.100.24 /peer 'X-Forwarded-For: 192.0.2.9' | tr -d '\r')
peer=$(echo "$echoed" | sed -n 's/^X-Peer: //Ip')
[[ "$peer" =~ ^[0-9.]+$ && "$peer" != 198.51.100.24 ]] || fail "ip.peer is not the TCP peer: $peer"
echo "$echoed" | grep -qi "^X-Real-Ip: 198.51.100.24$" || fail "ip.src is not the PROXY protocol client"
echo "$echoed" | grep -qi "^X-Forwarded-For: 192.0.2.9, $peer$" || fail "X-Forwarded-For is not the received chain and the peer: $(echo "$echoed" | grep -i x-forwarded-for)"
for port in 9200 9202; do
  r=$(curl -fsS "$HELPER/l4/tcp?port=$port&send=NAME")
  [ "$r" = "p$port" ] || fail "layer-4 range port $port reached $r"
done
pass "G9: sites bound to listener ports, ip.peer and X-Forwarded-For behind the PROXY protocol, a layer-4 port range on the arriving port"

# Origin address policy (special-purpose addresses) and CDN-Loop.
NODE_ID=$(curl -fsS "$HELPER/node-id")
sha256() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; }
CDN_ID="edgeweir-$(printf '%s' "$NODE_ID" | sha256 | cut -c1-16)"
echoed=$(curl -fsS -H 'Host: demo.test' -H 'CDN-Loop: other-cdn.example; v=1' "$NODE/cdn-loop")
echo "$echoed" | tr -d '\r' | grep -qi "^Cdn-Loop: other-cdn.example; v=1, $CDN_ID\$" ||
  fail "origin did not receive CDN-Loop with this node's cdn-id appended: $(echo "$echoed" | grep -i cdn-loop)"
pass "CDN-Loop forwarded with this node's cdn-id ($CDN_ID)"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: demo.test' -H "CDN-Loop: x, $CDN_ID" "$NODE/looped")
[ "$code" = 508 ] || fail "request carrying this node's cdn-id returned $code, want 508"
code=$(status_code loop.test)
[ "$code" = 508 ] || fail "origin pointing back at the node returned $code, want 508 (loop detected)"
pass "loops are rejected with 508"
code=$(status_code forbidden.test)
[ "$code" = 502 ] || fail "origin 127.0.0.1 returned $code, want 502"
code=$(status_code hidden.test)
[ "$code" = 502 ] || fail "origin resolving outside the allow list returned $code, want 502"
compose logs node | grep "special-purpose address" >/dev/null || fail "refused origin not reported as a warning"
origin_health_has() { curl -fsS "$HELPER/origin-health" | grep -q -- "$1"; }
WAIT_SECS=30 wait_for "DNS answer refusal in origin health" origin_health_has "^site-hidden o1 address_forbidden dns hidden: every address"
WAIT_SECS=30 wait_for "literal refusal in origin health" origin_health_has "^site-forbidden o1 address_forbidden address 127.0.0.1 is a special-purpose address"
pass "special-purpose origins refused (literal and DNS answer), allow-listed Docker network served"

# Origin HTTPS verifies the origin's configured name (SNI) against the
# trusted CA. tls-ok and tls-bad share the same address and port: a
# connection verified for origin.test must never be reused for wrong.test.
body=$(curl -s -H 'Host: tls-ok.test' "$NODE/tls-1")
echo "$body" | grep -q "tls origin ok sni=origin.test" || fail "trusted CA + matching name: got '$body'"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: tls-bad.test' "$NODE/tls-2")
[ "$code" = 502 ] || fail "trusted CA + wrong name returned $code, want 502"
body=$(curl -s -H 'Host: tls-ok.test' "$NODE/tls-3")
echo "$body" | grep -q "tls origin ok sni=origin.test" || fail "matching name after a mismatch: got '$body'"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: tls-bad.test' "$NODE/tls-4")
[ "$code" = 502 ] || fail "wrong name after a verified connection returned $code, want 502 (connection reused?)"
WAIT_SECS=30 wait_for "tls_failed in origin health" origin_health_has "^site-tls-bad o1 tls_failed "
pass "origin HTTPS: trusted CA + matching name 200, wrong name 502 (tls_failed)"

# The cache key sees every header (not only the first 100): a key header
# behind 150 others still splits the variants.
x_cache_keyed() { # accept-language
  curl -s -o /dev/null -D - -H 'Host: keyed.test' "${pad[@]}" -H "Accept-Language: $1" "$NODE/keyed" |
    tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache"{print $2}'
}
[ "$(x_cache_keyed de)" = MISS ] || fail "keyed.test first request is not a MISS"
[ "$(x_cache_keyed de)" = HIT ] || fail "keyed.test second request is not a HIT"
[ "$(x_cache_keyed en)" = MISS ] || fail "another Accept-Language behind 150 headers shares the cached variant"
curl -fsS -H 'Host: keyed.test' "${pad[@]}" -H 'Accept-Language: en' "$NODE/keyed" | grep -q "Accept-Language: en" ||
  fail "keyed.test served the wrong variant"
pass "cache key reads every request header"

# RFC 9111 3.5: requests with Authorization bypass the cache unless the
# rule sets cache_authorized.
x_cache_auth() { # host path
  curl -s -o /dev/null -D - -H "Host: $1" -H 'Authorization: Bearer e2e' "$NODE$2" |
    tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache"{print $2}'
}
[ "$(x_cache_auth demo.test /auth)" = BYPASS ] || fail "Authorization request was looked up in the cache"
[ "$(x_cache_auth demo.test /auth)" = BYPASS ] || fail "Authorization response was stored"
[ "$(x_cache_path demo.test /auth)" = MISS ] || fail "anonymous request after Authorization requests is not a MISS"
[ "$(x_cache_auth auth.test /auth)" = MISS ] || fail "cache_authorized rule: first request is not a MISS"
[ "$(x_cache_auth auth.test /auth)" = HIT ] || fail "cache_authorized rule: second request is not a HIT"
pass "Authorization bypasses the cache unless the rule allows it"

# Purges match nginx's normalized path: /%73tatic/ is /static/.
[ "$(x_cache_path demo.test /%73tatic/e2e.js)" = MISS ] || fail "/%73tatic/e2e.js first request is not a MISS"
[ "$(x_cache_path demo.test /static/e2e.js)" = HIT ] || fail "/static/e2e.js does not share the key of /%73tatic/e2e.js"
task=$(curl -fsS -X POST "$HELPER/purge-prefix?site=site-demo&host=demo.test&path=/static/")
wait_for "purge task $task" sh -c "curl -fsS $HELPER/task-results | grep -q '^$task TASK_STATE_SUCCEEDED'"
[ "$(x_cache_path demo.test /%73tatic/e2e.js)" = MISS ] || fail "prefix purge of /static/ did not cover /%73tatic/e2e.js"
pass "prefix purge covers percent-encoded variants"

# Dynamic bans, with the client address taken from the PROXY protocol.
# (Responses are read completely first: with pipefail an early grep -q
# would fail the pipeline through SIGPIPE.)
pp_status() { local r; r=$(pp_request "$1" "$2" "/ban-$RANDOM" | tr -d '\r'); echo "$r" | sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p'; }
pp_banned() { local r; r=$(pp_request "$1" "$2" /banned | tr -d '\r'); grep -qi '^X-Edgeweir-Error: ip-banned$' <<<"$r"; }
resp=$(curl -fsS -X POST "$HELPER/ban?site=site-demo&cidr=198.51.100.23/32") # "<id> <sequence>"
site_ban=${resp% *}
WAIT_SECS=10 wait_for "site ban $site_ban" pp_banned demo.test 198.51.100.23
[ "$(pp_status keyed.test 198.51.100.23)" = 200 ] || fail "a site ban of demo.test also blocked keyed.test"
[ "$(pp_status demo.test 198.51.100.24)" = 200 ] || fail "the site ban blocked a neighbouring address"
resp=$(curl -fsS -X POST "$HELPER/ban?cidr=198.51.100.0/24")
platform_ban=${resp% *} seq=${resp#* }
WAIT_SECS=10 wait_for "platform ban $platform_ban" pp_banned keyed.test 198.51.100.24
[ "$(pp_status demo.test 203.0.113.9)" = 200 ] || fail "the platform ban blocked an address outside it"
ban_status_is() { curl -fsS "$HELPER/ban-status" | grep -q "^$1 2 0 0 no$"; }
WAIT_SECS=30 wait_for "ban status reported" ban_status_is "$seq"
listed=$(compose exec -T node edgeweir-node bans --list)
grep -q '"cidr": "198.51.100.0/24"' <<<"$listed" || fail "edgeweir-node bans does not list the platform ban: $listed"
curl -fsS -X POST "$HELPER/unban?id=$platform_ban" >/dev/null
seq=$(curl -fsS -X POST "$HELPER/unban?id=$site_ban")
pp_allowed() { [ "$(pp_status "$1" "$2")" = 200 ]; }
WAIT_SECS=10 wait_for "unbanned" pp_allowed demo.test 198.51.100.23
pp_allowed keyed.test 198.51.100.24 || fail "the platform ban outlived its removal"
pass "site ban 403 on its site only, platform ban on every site, unban restores access"

# Bans answer with the site's error page (or the built-in one).
resp=$(curl -fsS -X POST "$HELPER/ban?site=site-pages&cidr=198.51.100.77/32")
page_ban=${resp% *}
WAIT_SECS=10 wait_for "site ban $page_ban" pp_banned pages.test 198.51.100.77
r=$(pp_request pages.test 198.51.100.77 /banned-page | tr -d '\r')
grep -q '^Content-Type: text/html; charset=utf-8$' <<<"$r" && grep -q '^Cache-Control: no-store$' <<<"$r" ||
  fail "ban page headers: $(head -12 <<<"$r")"
rid=$(sed -n 's/^X-Request-Id: //p' <<<"$r")
grep -q "<h1>pages.test 403 198.51.100.77 $rid</h1>" <<<"$r" || fail "ban without the site's page: $(tail -1 <<<"$r")"
curl -fsS -X POST "$HELPER/unban?id=$page_ban" >/dev/null
WAIT_SECS=10 wait_for "unbanned pages.test" pp_allowed pages.test 198.51.100.77
pass "a ban answers with the site's 403 page (status, client address, request id)"

# Challenges. The node fetched the cluster's keys with the configuration.
hdrs() { curl -s -o /dev/null -D - "$@" | tr -d '\r'; }
status_of() { sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p'; }
header_of() { awk -v h="$1" -F': ' 'tolower($1)==tolower(h){print $2}'; }
cookie_of() { header_of set-cookie | cut -d';' -f1; }
state=$(compose exec -T node edgeweir-node security)
grep -q '"current": "e2e-key-2"' <<<"$state" || fail "challenge keys not installed: $state"
resp=$(hdrs -H 'Host: ua.test' -A 'e2e-browser' "$NODE/ua-page?x=1")
[ "$(status_of <<<"$resp")" = 302 ] || fail "Under Attack cookie302 answered $(status_of <<<"$resp"), want 302"
[ "$(header_of x-edgeweir-challenge <<<"$resp")" = cookie302 ] || fail "no X-Edgeweir-Challenge: cookie302"
[ "$(header_of location <<<"$resp")" = "http://ua.test/ua-page?x=1" ] || fail "cookie302 Location: $(header_of location <<<"$resp")"
pass_cookie=$(cookie_of <<<"$resp")
case "$pass_cookie" in __ew_pass=v1.e2e-key-2.*) ;; *) fail "pass cookie: $pass_cookie" ;; esac
header_of set-cookie <<<"$resp" | grep -q '; HttpOnly; SameSite=Lax' || fail "pass cookie attributes: $(header_of set-cookie <<<"$resp")"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: ua.test' -A 'e2e-browser' -H "Cookie: $pass_cookie" "$NODE/ua-page?x=1")
[ "$code" = 200 ] || fail "request with the pass returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: ua.test' -A 'another-agent' -H "Cookie: $pass_cookie" "$NODE/ua-page")
[ "$code" = 302 ] || fail "pass accepted for another User-Agent ($code)"
forged=${pass_cookie%?}
case "$pass_cookie" in *A) forged="${forged}B" ;; *) forged="${forged}A" ;; esac
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: ua.test' -A 'e2e-browser' -H "Cookie: $forged" "$NODE/ua-page")
[ "$code" = 302 ] || fail "forged pass accepted ($code)"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: js.test' -A 'e2e-browser' -H "Cookie: $pass_cookie" "$NODE/")
[ "$code" = 403 ] || fail "pass of ua.test accepted on js.test ($code)"
code=$(curl -s -L -o /dev/null -w '%{http_code}' -b '' -c /dev/null -A 'e2e-browser' --connect-to "ua.test:80:127.0.0.1:${E2E_NODE_PORT:-28080}" "http://ua.test/followed")
[ "$code" = 200 ] || fail "a client with cookies following redirects got $code"
resp=$(hdrs -X POST -H 'Host: ua.test' -d 'x=1' "$NODE/form")
[ "$(status_of <<<"$resp")" = 403 ] && [ "$(header_of x-edgeweir-challenge <<<"$resp")" = required ] &&
  [ "$(header_of content-type <<<"$resp")" = "text/plain; charset=utf-8" ] && [ -z "$(header_of x-edgeweir-error <<<"$resp")" ] ||
  fail "POST without a pass: $(status_of <<<"$resp") $(header_of x-edgeweir-challenge <<<"$resp") $(header_of content-type <<<"$resp")"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Host: ua.test' -A 'e2e-browser' -H "Cookie: $pass_cookie" -d 'x=1' "$NODE/form")
[ "$code" = 200 ] || fail "POST with a pass returned $code"
pass "Under Attack cookie302: 302 with a pass bound to site and User-Agent, POST without a pass 403"

# HTTP-01 tokens that are not the node's go to the origin, uncached and
# unchallenged (the origin's own certificates).
for host in demo.test ua.test; do
  resp=$(curl -s -D - -H "Host: $host" "$NODE/.well-known/acme-challenge/origin-token_1" | tr -d '\r')
  [ "$(status_of <<<"$resp")" = 200 ] && grep -q "^Hostname:" <<<"$resp" && [ "$(header_of x-cache <<<"$resp")" = BYPASS ] ||
    fail "foreign HTTP-01 token on $host: $(head -1 <<<"$resp") X-Cache $(header_of x-cache <<<"$resp")"
done
pass "HTTP-01 tokens of the origin reach the origin, uncached, also under Under Attack"

verify() { # host token answer -> response headers
  hdrs -X POST -H "Host: $1" -A 'e2e-browser' --data-urlencode "t=$2" --data-urlencode "a=$3" --data-urlencode "r=/after?q=1" "$NODE/.edgeweir/challenge/verify"
}
page=$(curl -s -D "$TMPDIR_E2E/js.h" -H 'Host: js.test' -A 'e2e-browser' "$NODE/js-page")
[ "$(tr -d '\r' <"$TMPDIR_E2E/js.h" | status_of)" = 403 ] || fail "js challenge page status"
csp=$(tr -d '\r' <"$TMPDIR_E2E/js.h" | header_of content-security-policy)
nonce=$(sed -n "s/.*script-src 'nonce-\([^']*\)'.*/\1/p" <<<"$csp")
[ -n "$nonce" ] && grep -q "<script nonce=\"$nonce\">" <<<"$page" || fail "challenge page without its CSP nonce: $csp"
grep -q "default-src 'none'" <<<"$csp" && grep -q "frame-ancestors 'none'" <<<"$csp" || fail "CSP: $csp"
token=$(sed -n 's/.*name="t" value="\([^"]*\)".*/\1/p' <<<"$page" | head -1)
answer=$(printf '%s' "$token" | sha256 | cut -d' ' -f1)
resp=$(verify js.test "$token" "$answer")
[ "$(status_of <<<"$resp")" = 303 ] && [ "$(header_of location <<<"$resp")" = "http://js.test/after?q=1" ] ||
  fail "js verify: $(status_of <<<"$resp") $(header_of location <<<"$resp")"
js_cookie=$(cookie_of <<<"$resp")
[ -n "$js_cookie" ] || fail "js verify set no pass"
resp=$(verify js.test "$token" "$answer")
[ "$(status_of <<<"$resp")" = 303 ] && [ -z "$(cookie_of <<<"$resp")" ] || fail "a redeemed token was accepted again"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: js.test' -A 'e2e-browser' -H "Cookie: $js_cookie" "$NODE/after?q=1")
[ "$code" = 200 ] || fail "js pass returned $code"
pass "js challenge: CSP nonce, token redeemed once, 303 with a pass"

page=$(curl -s -H 'Host: pow.test' -A 'e2e-browser' "$NODE/pow-page")
token=$(sed -n 's/.*name="t" value="\([^"]*\)".*/\1/p' <<<"$page" | head -1)
grep -q 'data-d="8"' <<<"$page" || fail "pow page without the site's difficulty"
n=0
until printf '%s:%d' "$token" "$n" | sha256 | grep -q '^00'; do n=$((n + 1)); done
resp=$(verify pow.test "$token" "$n")
[ "$(status_of <<<"$resp")" = 303 ] && [ -n "$(cookie_of <<<"$resp")" ] || fail "pow verify with n=$n: $(status_of <<<"$resp")"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: pow.test' -A 'e2e-browser' -H "Cookie: $(cookie_of <<<"$resp")" "$NODE/pow-page")
[ "$code" = 200 ] || fail "pow pass returned $code"
worker=$(hdrs -H 'Host: pow.test' "$NODE/.edgeweir/challenge/worker.js")
[ "$(status_of <<<"$worker")" = 200 ] && header_of content-type <<<"$worker" | grep -q javascript || fail "worker script: $worker"
resp=$(hdrs -H 'Host: demo.test' "$NODE/.edgeweir/other")
[ "$(status_of <<<"$resp")" = 404 ] && [ "$(header_of x-edgeweir-error <<<"$resp")" = not-found ] || fail "reserved prefix reached the origin: $resp"
pass "pow challenge (8 bits), worker script, reserved prefix answered at the edge"

# The probes' health endpoint (probe-health-v1): any Host, ahead of loops,
# challenges and bans, never cached.
health_ok() { # response headers and body
  [ "$(status_of <<<"$1")" = 200 ] && [ "$(header_of content-type <<<"$1")" = text/plain ] &&
    [ "$(header_of cache-control <<<"$1")" = no-store ] && [ "$(header_of content-length <<<"$1")" = 2 ] &&
    [ -z "$(header_of x-cache <<<"$1")" ] && [ "$(tail -1 <<<"$1")" = ok ]
}
for h in unknown.test demo.test ua.test health.edgeweir.invalid; do
  r=$(curl -s -D - -H "Host: $h" -A e2e-browser "$NODE/.edgeweir/health?x=1" | tr -d '\r')
  health_ok "$r" || fail "health endpoint for Host $h: $r"
done
r=$(curl -s -D - -H 'Host: demo.test' -H "CDN-Loop: $CDN_ID" "$NODE/.edgeweir/health" | tr -d '\r')
health_ok "$r" || fail "health endpoint with this node's CDN-Loop: $(status_of <<<"$r")"
[ "$(curl -s -o /dev/null -w '%{http_code}' -I -H 'Host: unknown.test' "$NODE/.edgeweir/health")" = 200 ] || fail "HEAD /.edgeweir/health"
r=$(pp_request unknown.test 198.51.100.99 /.edgeweir/health | tr -d '\r')
health_ok "$r" || fail "health endpoint on the PROXY protocol listener: $r"
resp=$(curl -fsS -X POST "$HELPER/ban?cidr=198.51.100.66/32")
health_ban=${resp% *}
WAIT_SECS=10 wait_for "platform ban $health_ban" pp_banned demo.test 198.51.100.66
r=$(pp_request demo.test 198.51.100.66 /.edgeweir/health | tr -d '\r')
health_ok "$r" || fail "health endpoint for a banned address: $(status_of <<<"$r")"
curl -fsS -X POST "$HELPER/unban?id=$health_ban" >/dev/null
pass "health endpoint: 200 ok for any Host, HEAD, PROXY protocol, loops, challenges and bans do not apply"

tls_health() { curl -fsS "$HELPER/tls-health?$1"; }
[ "$(tls_health 'sni=health.edgeweir.invalid')" = "health.edgeweir.invalid 200 ok" ] ||
  fail "HTTPS health with SNI health.edgeweir.invalid: $(tls_health 'sni=health.edgeweir.invalid')"
[ "$(tls_health 'sni=HEALTH.edgeweir.INVALID&host=demo.test')" = "health.edgeweir.invalid 200 ok" ] ||
  fail "HTTPS health, SNI in another case, Host of a site"
[ "$(tls_health 'sni=')" = "health.edgeweir.invalid 200 ok" ] || fail "HTTPS health without SNI: $(tls_health 'sni=')"
case "$(tls_health 'sni=health.edgeweir.invalid&path=/')" in "health.edgeweir.invalid 421 "*) ;;
  *) fail "health SNI reached another path: $(tls_health 'sni=health.edgeweir.invalid&path=/')" ;; esac
case "$(tls_health 'sni=&host=demo.test&path=/.well-known/acme-challenge/x')" in "health.edgeweir.invalid 421 "*) ;;
  *) fail "no-SNI connection reached a site: $(tls_health 'sni=&host=demo.test&path=/.well-known/acme-challenge/x')" ;; esac
case "$(tls_health 'sni=unknown.test')" in handshake-failed*) ;; *) fail "unknown SNI completed a handshake" ;; esac
case "$(tls_health 'sni=old.test')" in handshake-failed*) ;; *) fail "SNI of a disabled site completed a handshake" ;; esac
key_mode=$(compose exec -T node stat -c '%a' /var/lib/edgeweir-node/health.key)
[ "$key_mode" = 600 ] || fail "health.key mode $key_mode"
pass "HTTPS health: self-signed health certificate for SNI health.edgeweir.invalid and no SNI, 421 for anything else"

token_of() { sed -n 's/.*name="t" value="\([^"]*\)".*/\1/p' | head -1; }
page=$(curl -s -H 'Host: captcha.test' -A 'e2e-browser' -H 'Accept-Language: zh-CN,zh;q=0.9' "$NODE/c")
grep -q 'src="data:image/png;base64,' <<<"$page" && grep -q 'name="alt" value="pow"' <<<"$page" && grep -q '<html lang="zh-CN">' <<<"$page" ||
  fail "captcha page without image, alternative or Chinese text"
token=$(token_of <<<"$page")
page=$(curl -s -X POST -H 'Host: captcha.test' -A 'e2e-browser' --data-urlencode "t=$token" --data-urlencode "a=ZZZZZ" --data-urlencode "r=/c" "$NODE/.edgeweir/challenge/verify")
grep -q 'role="alert"' <<<"$page" || fail "wrong captcha answer without an error message"
token=$(token_of <<<"$page")
page=$(curl -s -X POST -H 'Host: captcha.test' -A 'e2e-browser' --data-urlencode "t=$token" --data-urlencode "alt=pow" --data-urlencode "r=/c" "$NODE/.edgeweir/challenge/verify")
grep -q 'data-d="8"' <<<"$page" || fail "captcha alternative is not the high-difficulty proof of work"
token=$(token_of <<<"$page")
n=0
until printf '%s:%d' "$token" "$n" | sha256 | grep -q '^00'; do n=$((n + 1)); done
resp=$(verify captcha.test "$token" "$n")
[ "$(status_of <<<"$resp")" = 303 ] && [ -n "$(cookie_of <<<"$resp")" ] || fail "high-difficulty proof of work: $(status_of <<<"$resp")"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: captcha.test' -A 'e2e-browser' -H "Cookie: $(cookie_of <<<"$resp")" "$NODE/c")
[ "$code" = 200 ] || fail "captcha-level pass from the proof of work returned $code"
pass "captcha: image page in Chinese, wrong answer shown, accessible proof of work grants the captcha level"

# CC: one address over 2 requests per second is banned and reported.
cc_codes=""
for _ in $(seq 1 14); do cc_codes="$cc_codes $(pp_status cc.test 203.0.113.50)"; done
grep -q 403 <<<"$cc_codes" || fail "no CC ban after 14 requests: $cc_codes"
[ "$(pp_status cc.test 203.0.113.51)" = 200 ] || fail "the CC ban hit another address"
pp_banned cc.test 203.0.113.50 || fail "the banned address still reaches cc.test"
security_event() { curl -fsS "$HELPER/security-events" | grep -q "^$1"; }
WAIT_SECS=30 wait_for "ip_banned event" security_event "ip_banned site-cc [a-z]* 203.0.113.50 ip_qps"
pass "CC: an address over its rate is banned once and reported"

# CC: sustained load on the site raises its level to cookie302.
end=$((SECONDS + 9))
i=0
while [ "$SECONDS" -lt "$end" ]; do
  i=$((i + 1))
  pp_status cc.test "198.18.$((i / 200)).$((i % 200 + 1))" >/dev/null &
  [ $((i % 10)) -eq 0 ] && { wait; sleep 0.1; }
done
wait
level_is() { compose exec -T node edgeweir-node security | grep -A2 '"site_id": "site-cc"' | grep -q "\"level\": \"$1\""; }
WAIT_SECS=15 wait_for "site-cc at cookie302" level_is cookie302
resp=$(pp_request cc.test 192.0.2.77 /under-load | tr -d '\r')
[ "$(status_of <<<"$resp")" = 302 ] && grep -qi '^X-Edgeweir-Challenge: cookie302$' <<<"$resp" || fail "CC level not applied: $(head -1 <<<"$resp")"
WAIT_SECS=30 wait_for "site_level event" security_event "site_level site-cc cookie302"
pass "CC: sustained load raised site-cc to cookie302 ($i requests)"

# CC: other thresholds keep the level; off and on again starts from normal.
rev=$(curl -fsS -X POST "$HELPER/cc?site_qps=40")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
level_is cookie302 || fail "a threshold change reset the CC level"
rev=$(curl -fsS -X POST "$HELPER/cc?enabled=false")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
state=$(compose exec -T node edgeweir-node security)
! grep -q '"site_id": "site-cc"' <<<"$state" || fail "site-cc listed with CC off"
[ "$(pp_status cc.test 192.0.2.78)" = 200 ] || fail "site-cc challenged with CC off"
sleep 2 # the next evaluation (every second) clears the state
rev=$(curl -fsS -X POST "$HELPER/cc?site_qps=40")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
level_is normal || fail "CC turned off and on again kept its level: $(compose exec -T node edgeweir-node security)"
[ "$(pp_status cc.test 192.0.2.79)" = 200 ] || fail "site-cc challenged after CC was turned off and on again"
pass "CC: a threshold change keeps the level, off and on again starts from normal"

# The node's OpenResty has Brotli, Zstandard and ModSecurity with the CRS.
features=$(curl -fsS "$HELPER/features")
for f in brotli-v1 zstd-v1 modsecurity-v1; do
  grep -qx "$f" <<<"$features" || fail "feature $f not reported: $features"
done
pass "brotli-v1, zstd-v1 and modsecurity-v1 reported"

# Compression, seen by a client inside the compose network (curl with
# Brotli and Zstandard). The origin gets no Accept-Encoding; the cached
# identity object serves every coding.
client() { compose run --rm --no-deps -T client "$@" 2>/dev/null; }
encoding() { # accept-encoding path -> "<x-cache> <content-encoding or -> <vary>"
  client -s -o /dev/null -D - -H 'Host: compress.test' ${1:+-H "Accept-Encoding: $1"} "http://node$2" |
    tr -d '\r' | awk -F': ' '
      tolower($1)=="x-cache" { c=$2 } tolower($1)=="content-encoding" { e=$2 } tolower($1)=="vary" { v=v $2 }
      END { print c, (e==""?"-":e), (v==""?"-":v) }'
}
[ "$(encoding 'gzip, deflate, br, zstd' /packed)" = "MISS zstd Accept-Encoding" ] || fail "zstd client (MISS): $(encoding 'gzip, deflate, br, zstd' /packed2)"
[ "$(encoding 'gzip, deflate, br' /packed)" = "HIT br Accept-Encoding" ] || fail "br client on the cached object: $(encoding 'gzip, deflate, br' /packed)"
[ "$(encoding 'gzip' /packed)" = "HIT gzip Accept-Encoding" ] || fail "gzip client on the cached object: $(encoding gzip /packed)"
[ "$(encoding '' /packed)" = "HIT - Accept-Encoding" ] || fail "identity client on the cached object: $(encoding '' /packed)"
[ "$(encoding 'zstd;q=0, br;q=0.5, gzip' /packed)" = "HIT gzip Accept-Encoding" ] || fail "q-values ignored: $(encoding 'zstd;q=0, br;q=0.5, gzip' /packed)"
[ "$(encoding 'br;q=1, zstd;q=1' /packed)" = "HIT zstd Accept-Encoding" ] || fail "equal q-values must prefer zstd"
plain=$(client -s -H 'Host: compress.test' http://node/packed)
grep -q "Hostname:" <<<"$plain" || fail "compress.test not served by the origin: $plain"
if grep -qi "^Accept-Encoding:" <<<"$plain"; then fail "the origin received Accept-Encoding for a site the edge compresses"; fi
for enc in zstd br gzip; do
  decoded=$(client -s --compressed -H 'Host: compress.test' -H "Accept-Encoding: $enc" http://node/packed)
  [ "$decoded" = "$plain" ] || fail "$enc response does not decode to the cached object"
done
hdr=$(client -s -o /dev/null -D - --compressed -H 'Host: compress.test' http://node/packed | tr -d '\r' | grep -i '^content-encoding:')
[ "$hdr" = "content-encoding: zstd" ] || [ "$hdr" = "Content-Encoding: zstd" ] || fail "curl --compressed got '$hdr', want zstd"
pass "compression: zstd, br, gzip and identity from one cached object, by q-value, curl --compressed decodes"

# Compression rules: a rule's codings win over the default preference, an
# empty list sends identity; config gzip=false leaves the cache alone.
coded() { encoding "$1" "$2" | cut -d' ' -f1,2; }
[ "$(coded 'zstd, br, gzip' /gz-only)" = "MISS gzip" ] || fail "compression rule [gzip]: $(encoding 'zstd, br, gzip' /gz-only)"
[ "$(coded 'zstd, br, gzip' /no-compress)" = "MISS -" ] || fail "compression rule []: $(encoding 'zstd, br, gzip' /no-compress)"
[ "$(coded 'gzip' /no-gzip)" = "MISS -" ] || fail "config gzip=false (MISS): $(encoding gzip /no-gzip)"
[ "$(coded 'gzip' /no-gzip)" = "HIT -" ] || fail "config gzip=false on the cached object: $(encoding gzip /no-gzip)"
[ "$(coded 'gzip, br' /no-gzip)" = "HIT br" ] || fail "config gzip=false keeps br: $(encoding 'gzip, br' /no-gzip)"
pass "compression rules and config gzip=false without a cache bypass"

# OWASP CRS: the detect site logs, the block site answers 403, both on
# cache hits too; demo.test has no CRS.
crs() { # host [curl args...] -> "<status> <x-cache> <x-edgeweir-error>"
  local host=$1; shift
  curl -s -o /dev/null -D - -H "Host: $host" "$@" | tr -d '\r' | awk -F': ' '
    NR==1 { split($0, a, " "); s=a[2] } tolower($1)=="x-cache" { c=$2 } tolower($1)=="x-edgeweir-error" { e=$2 }
    END { print s, (c==""?"-":c), (e==""?"-":e) }'
}
XSS_REFERER='Referer: <script>alert(1)</script>'
[ "$(crs crs-detect.test "$NODE/crs-page")" = "200 MISS -" ] || fail "crs-detect first request: $(crs crs-detect.test "$NODE/crs-page")"
[ "$(crs crs-detect.test -H "$XSS_REFERER" "$NODE/crs-page")" = "200 HIT -" ] || fail "detect mode blocked a cache hit"
[ "$(crs crs-block.test "$NODE/crs-page")" = "200 MISS -" ] || fail "crs-block clean request"
[ "$(crs crs-block.test "$NODE/crs-page")" = "200 HIT -" ] || fail "crs-block clean cache hit"
[ "$(crs crs-block.test -H "$XSS_REFERER" "$NODE/crs-page")" = "403 - waf-blocked" ] || fail "XSS on a cached object: $(crs crs-block.test -H "$XSS_REFERER" "$NODE/crs-page")"
[ "$(crs crs-block.test "$NODE/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")" = "403 - waf-blocked" ] || fail "XSS in the query not blocked"
[ "$(crs crs-block.test -X POST --data-urlencode 'comment=<script>alert(1)</script>' "$NODE/comments")" = "403 - waf-blocked" ] || fail "XSS in the body not blocked"
curl -s -D "$TMPDIR_E2E/crs.h" -o "$TMPDIR_E2E/crs.b" -H 'Host: crs-block.test' -H 'Accept-Language: zh-CN' "$NODE/search?q=%3Cscript%3Ealert(5)%3C%2Fscript%3E"
grep -q '<html lang="zh-CN">' "$TMPDIR_E2E/crs.b" && grep -q '<h1>访问被拒绝</h1>' "$TMPDIR_E2E/crs.b" &&
  grep -qi '^content-type: text/html; charset=utf-8' "$TMPDIR_E2E/crs.h" || fail "CRS block without the built-in 403 page: $(cat "$TMPDIR_E2E/crs.b")"
[ "$(tr -d '\r' <"$TMPDIR_E2E/crs.h" | header_of content-length)" = "$(wc -c <"$TMPDIR_E2E/crs.b" | tr -d ' ')" ] ||
  fail "CRS page Content-Length $(tr -d '\r' <"$TMPDIR_E2E/crs.h" | header_of content-length) for $(wc -c <"$TMPDIR_E2E/crs.b") bytes"
[ "$(crs crs-block.test "$NODE/item?id=1%27%20OR%20%271%27%3D%271")" = "200 MISS -" ] || fail "excluded rule 942100 still blocks: $(crs crs-block.test "$NODE/item?id=1%27%20OR%20%271%27%3D%271")"
[ "$(crs crs-detect.test "$NODE/item?id=1%27%20OR%20%271%27%3D%271")" = "200 MISS -" ] || fail "detect mode blocked SQLi"
[ "$(crs demo.test "$NODE/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")" = "200 MISS -" ] || fail "a site without CRS answered the payload with $(crs demo.test "$NODE/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")"
echoed=$(curl -fsS -H 'Host: crs-detect.test' "$NODE/crs-echo")
if grep -qi "x-edgeweir" <<<"$echoed"; then fail "X-Edgeweir-Waf reached the origin"; fi
logs_have() { curl -fsS "$HELPER/logs" | grep -Eq "$1"; }
WAIT_SECS=30 wait_for "blocked request in the access logs" logs_have '^site-crs-block 403 /search true [0-9,]*949110'
WAIT_SECS=30 wait_for "detected SQLi in the access logs" logs_have '^site-crs-detect 200 /item false [0-9,]*942100'
logs_have '^site-crs-block 200 /item false -$' || fail "excluded rule 942100 logged for crs-block: $(curl -fsS "$HELPER/logs" | grep /item)"
logs_have '^site-crs-detect 200 /crs-page false -$' || fail "a clean request matched CRS rules: $(curl -fsS "$HELPER/logs" | grep crs-page)"
pass "CRS: detect logs without blocking, block answers 403 (cache hits too), exclusions, no effect on other sites"

# Without CRS sites nginx.conf does not load ModSecurity at all.
conf_loads_modsecurity() { compose exec -T node grep -q '^load_module ' /var/lib/edgeweir-node/nginx/conf/nginx.conf; }
rev=$(curl -fsS -X POST "$HELPER/crs?enabled=false")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
if conf_loads_modsecurity; then fail "nginx.conf loads ModSecurity without CRS sites"; fi
[ "$(crs crs-block.test "$NODE/search?q=%3Cscript%3Ealert(2)%3C%2Fscript%3E")" = "200 MISS -" ] || fail "CRS still active after it was turned off"
rev=$(curl -fsS -X POST "$HELPER/crs?enabled=true")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
conf_loads_modsecurity || fail "nginx.conf does not load ModSecurity for CRS sites"
[ "$(crs crs-block.test "$NODE/search?q=%3Cscript%3Ealert(3)%3C%2Fscript%3E")" = "403 - waf-blocked" ] || fail "CRS not active again"
pass "CRS off: ModSecurity not loaded; on again: blocking"

# Cache-Tag never reaches clients unless the site keeps it, cache hits
# included (the edge reads $upstream_http_cache_tag of cached objects).
hv() { # host path [curl args...] -> response headers
  local host=$1 path=$2
  shift 2
  curl -s -o /dev/null -D - -H "Host: $host" "$@" "$NODE$path" | tr -d '\r'
}
cache_is() { [ "$(hv "$@" | header_of x-cache)" = "$CACHE" ]; }
r=$(hv tags.test '/tagged?tags=Product-42,All')
[ "$(header_of x-cache <<<"$r")" = MISS ] && [ -z "$(header_of cache-tag <<<"$r")" ] || fail "tags.test MISS: $r"
r=$(hv tags.test '/tagged?tags=Product-42,All')
[ "$(header_of x-cache <<<"$r")" = HIT ] && [ -z "$(header_of cache-tag <<<"$r")" ] || fail "tags.test HIT: $r"
r=$(hv keep.test '/tagged?tags=a,b')
[ "$(header_of x-cache <<<"$r")" = MISS ] && [ "$(header_of cache-tag <<<"$r")" = "a,b" ] || fail "keep.test MISS: $r"
r=$(hv keep.test '/tagged?tags=a,b')
[ "$(header_of x-cache <<<"$r")" = HIT ] && [ "$(header_of cache-tag <<<"$r")" = "a,b" ] || fail "keep.test HIT without Cache-Tag: $r"
pass "Cache-Tag hidden by default, forwarded for sites that keep it (cache hits too)"

# Request ids: nginx's, or the client's when valid; the origin sees the
# same one and its own never reaches the client.
r=$(hv tags.test "/echo?u=$RANDOM")
id=$(header_of x-request-id <<<"$r")
[[ "$id" =~ ^[0-9a-f]{32}$ ]] && [ "$(grep -ci '^x-request-id:' <<<"$r")" = 1 ] || fail "request id: $r"
body=$(curl -s -D "$TMPDIR_E2E/rid.h" -H 'Host: tags.test' -H 'X-Request-Id: e2e-request-0001' "$NODE/echo?u=$RANDOM")
grep -q "rid e2e-request-0001" <<<"$body" && [ "$(tr -d '\r' <"$TMPDIR_E2E/rid.h" | header_of x-request-id)" = e2e-request-0001 ] ||
  fail "client request id not reused: $body"
[[ "$(hv tags.test "/echo?u=$RANDOM" -H 'X-Request-Id: bad id!' | header_of x-request-id)" =~ ^[0-9a-f]{32}$ ]] || fail "invalid client request id kept"
pass "X-Request-Id: the client's when valid, else nginx's; the origin sees it, never its own"

# Purge by tag through the control socket (POST /v1/purge, with the id of
# the agent's marker set so that the agent keeps it).
r=$(hv tags.test '/tagged?plain=1')
[ "$(header_of x-cache <<<"$r")" = MISS ] || fail "untagged object: $r"
CACHE=HIT cache_is tags.test '/tagged?plain=1' || fail "untagged object not cached"
tag_purge() { # site tag
  local set now
  set=$(control GET /v1/purge | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
  # Milliseconds after every epoch the agent assigned before (perl-base has
  # no Time::HiRes).
  now=$(compose exec -T node perl -e 'printf("%d", time() * 1000 + 999)')
  control POST /v1/purge "{\"id\":\"$set\",\"markers\":[{\"site_id\":\"$1\",\"type\":\"tag\",\"tag\":\"$2\",\"epoch\":$now}]}" |
    grep -q "\"id\":\"$set\"" || fail "tag purge of $2 on $1 rejected"
}
tag_purge site-tags product-42
CACHE=MISS cache_is tags.test '/tagged?tags=Product-42,All' || fail "tagged object still cached after its tag was purged"
CACHE=HIT cache_is tags.test '/tagged?tags=Product-42,All' || fail "refetched tagged object not cached"
CACHE=HIT cache_is tags.test '/tagged?plain=1' || fail "a tag purge moved an untagged object"
pass "tag purge: the tagged object misses once, an untagged one stays cached"

# Slices: the tag of the last slice (a slice subrequest) moves every slice.
r=$(hv slice.test '/big.bin')
[ "$(header_of x-cache <<<"$r")" = MISS ] && [ "$(header_of content-length <<<"$r")" = 3145728 ] || fail "slice.test: $r"
CACHE=HIT cache_is slice.test '/big.bin' -H 'Range: bytes=3000000-3000010' || fail "last slice not cached"
tag_purge site-slice 'range-bytes=2097152-3145727'
CACHE=MISS cache_is slice.test '/big.bin' -H 'Range: bytes=0-10' || fail "a tag only a slice subrequest saw did not move the object"
CACHE=HIT cache_is slice.test '/big.bin' -H 'Range: bytes=0-10' || fail "first slice not cached again"
pass "slice subrequests index their Cache-Tag"

# Background updates (stale-while-revalidate): the refreshed object's tag
# moves it although only the background subrequest saw it.
# The origin numbers its responses: gen-1 for the first fetch, gen-2 for
# the background update. Objects stay fresh for a second only, so cached
# answers are HIT or STALE; a moved key is a MISS.
CACHE=MISS cache_is swr.test /gen || fail "swr.test first request"
sleep 2
CACHE=STALE cache_is swr.test /gen || fail "swr.test not served stale while updating"
sleep 1
tag_purge site-swr gen-99
[ "$(hv swr.test /gen | header_of x-cache)" != MISS ] || fail "an unrelated tag moved swr.test"
tag_purge site-swr gen-2
CACHE=MISS cache_is swr.test /gen || fail "a tag only the background update saw did not move the object"
pass "background updates index their Cache-Tag"

# stale-if-error: for an origin's 5xx the origin layer closes the
# connection without a response and the edge serves its expired copy after
# one attempt (each attempt is a trip to the origin). The edge keeps no idle
# connections to the origin layer: nginx tries a request that failed on a
# reused connection again on another one. /flaky answers its first request
# and fails every later one. One client connection carries the three
# requests, so they reach one worker, where the first two would leave an
# idle connection to the origin layer; /slow outlasts the object's second
# of freshness.
r=$(curl -s -D - -H 'Host: sie.test' -o /dev/null "$NODE/flaky" -o /dev/null "$NODE/slow" -o /dev/null "$NODE/flaky" |
  tr -d '\r' | awk -F': ' '/^HTTP\//{split($0,a," ");s=a[2]} tolower($1)=="x-cache"{printf "%s %s;", s, $2}')
hits=$(curl -fsS "$HELPER/flaky?port=8082")
[ "$r" = "200 MISS;200 MISS;200 STALE;" ] && [ "$hits" = 2 ] || fail "stale-if-error: $r with $hits origin requests (want 2)"
pass "stale-if-error: the expired copy after one origin attempt"

# Error pages: unknown and offline hosts (built-in, then the platform's
# page for disabled sites), origin failures (built-in), intercepted origin
# errors (site), origin errors without a page pass unchanged.
page_of() { # host path [curl args...] -> "<status> <x-edgeweir-error> <content-type> <cache-control>" then the body
  local host=$1 path=$2
  shift 2
  curl -s -D "$TMPDIR_E2E/page.h" -o "$TMPDIR_E2E/page.b" -H "Host: $host" "$@" "$NODE$path"
  tr -d '\r' <"$TMPDIR_E2E/page.h" | awk -F': ' 'NR==1{split($0,a," ");s=a[2]} tolower($1)=="x-edgeweir-error"{e=$2} tolower($1)=="content-type"{t=$2} tolower($1)=="cache-control"{c=$2} END{print s, e, t, c}'
  cat "$TMPDIR_E2E/page.b"
}
r=$(page_of nowhere.test / -H 'X-Request-Id: e2e-page-0001')
[ "$(head -1 <<<"$r")" = "404 unknown-host text/html; charset=utf-8 no-store" ] && grep -q '<h1>Site not found</h1>' <<<"$r" &&
  grep -q '<dt>Request ID</dt><dd class="rid">e2e-page-0001</dd>' <<<"$r" || fail "unknown host page: $r"
r=$(page_of nowhere.test / -H 'Accept-Language: zh-CN,zh;q=0.9')
grep -q '<h1>站点不存在</h1>' <<<"$r" || fail "unknown host page in Chinese: $r"
r=$(page_of old.test /)
[ "$(head -1 <<<"$r")" = "503 site-disabled text/html; charset=utf-8 no-store" ] && grep -q '<h1>Site disabled</h1>' <<<"$r" ||
  fail "disabled site page: $r"
r=$(page_of www.gone.test /)
[ "$(head -1 <<<"$r")" = "503 site-disabled text/html; charset=utf-8 no-store" ] && grep -q '<h1>Site disabled</h1>' <<<"$r" ||
  fail "disabled site page (wildcard offline host): $r"
rev=$(curl -fsS -X POST "$HELPER/disabled-page?enabled=true")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
r=$(page_of www.gone.test / -H 'X-Request-Id: e2e-page-0002')
[ "$(head -1 <<<"$r")" = "503 site-disabled text/html; charset=utf-8 no-store" ] &&
  grep -q '<h1>disabled www.gone.test e2e-page-0002</h1>' <<<"$r" || fail "disabled site page (platform template): $r"
rev=$(curl -fsS -X POST "$HELPER/disabled-page?enabled=false")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
r=$(page_of dead.test /x)
[ "$(head -1 <<<"$r")" = "502 origin-unreachable text/html; charset=utf-8 no-store" ] && grep -q '<h1>Origin unreachable</h1>' <<<"$r" ||
  fail "origin failure page: $r"
r=$(page_of pages.test /status/503)
[ "$(head -1 <<<"$r")" = "503 origin-error text/html; charset=utf-8 no-store" ] && grep -q '<h1>busy pages.test</h1>' <<<"$r" ||
  fail "intercepted origin error: $r"
! grep -qi '^etag:' "$TMPDIR_E2E/page.h" || fail "intercepted origin error kept its ETag"
r=$(page_of pages.test /status/404)
[ "$(head -1 <<<"$r" | cut -d' ' -f1)" = 404 ] && grep -q 'origin status 404' <<<"$r" || fail "origin 404 changed: $r"
r=$(page_of tags.test /status/503)
[ "$(head -1 <<<"$r" | cut -d' ' -f1)" = 503 ] && grep -q 'origin status 503' <<<"$r" || fail "origin 503 of a site without pages changed: $r"
curl -s -o /dev/null -H 'Host: pages.test' -H 'X-Request-Id: e2e-log-0001' "$NODE/logged"
logged() { curl -fsS "$HELPER/request-ids" | grep -q '^site-pages 200 /logged e2e-log-0001$'; }
WAIT_SECS=30 wait_for "request id in the access logs" logged
pass "error pages: platform, built-in and site pages, intercepted origin errors; request id in the access logs"

# nginx's own errors answer with built-in pages too: requests nginx refuses
# (a TLS handshake or garbage on the plain port, an invalid Host, a URI,
# headers or a body over the limits, plain HTTP on the HTTPS port) fail at
# the visitor; a CRS 400 keeps waf-blocked and is logged like the CRS's
# other blocks; HEAD gets the page's exact length and no body.
raw() { # request (printf format) -> the response, CR removed
  exec 3<>"/dev/tcp/127.0.0.1/${E2E_NODE_PORT:-28080}"
  printf "$1" >&3
  tr -d '\r' <&3
  exec 3<&-
}
own_page() { # status code title hop (response on stdin) -> true for that built-in page
  local r
  r=$(cat)
  [ "$(status_of <<<"$r")" = "$1" ] && [ "$(header_of x-edgeweir-error <<<"$r")" = "$2" ] &&
    [ "$(header_of content-type <<<"$r")" = "text/html; charset=utf-8" ] && [ "$(header_of cache-control <<<"$r")" = no-store ] &&
    grep -q "<h1>$3</h1>" <<<"$r" && failing_hop "$4" <<<"$r"
}
failing_hop() { # name (page on stdin) -> true when the hop trace fails at that hop
  local r
  r=$(cat)
  grep -q "<li class=\"x\"><i aria-hidden=\"true\">.*</i><b>$1</b>" <<<"${r//<\/li>/$'\n'}"
}
r=$(raw 'GARBAGE\r\n\r\n')
own_page 400 bad-request "Bad request" Visitor <<<"$r" || fail "malformed request line: $r"
r=$(raw '\026\003\001\002\000\001\000\001\374\003\003')
own_page 400 bad-request "Bad request" Visitor <<<"$r" || fail "TLS handshake on the plain port: $r"
r=$(raw 'GET / HTTP/1.1\r\nHost: a/b\r\n\r\n')
own_page 400 bad-request "Bad request" Visitor <<<"$r" && grep -q '<dt>Host</dt><dd></dd>' <<<"$r" || fail "invalid Host: $r"
big=$(head -c 9000 /dev/zero | tr '\0' a)
r=$(raw "GET /$big HTTP/1.1\r\nHost: demo.test\r\n\r\n")
own_page 414 uri-too-long "URL too long" Visitor <<<"$r" || fail "URI too long: $(head -12 <<<"$r")"
r=$(curl -s -D - -X POST -H 'Host: demo.test' -H 'Content-Length: 209715200' "$NODE/upload" | tr -d '\r')
own_page 413 body-too-large "Request too large" Visitor <<<"$r" || fail "body too large: $r"
r=$(page_of demo.test / -H 'X-Request-Id: e2e-big-0001' -H "Cookie: $big")
[ "$(head -1 <<<"$r")" = "400 header-too-large text/html; charset=utf-8 no-store" ] &&
  grep -q '<h1>Request header too large</h1>' <<<"$r" && failing_hop Visitor <<<"$r" || fail "header too large: $r"
len=$(tr -d '\r' <"$TMPDIR_E2E/page.h" | header_of content-length)
[ "$len" = "$(wc -c <"$TMPDIR_E2E/page.b" | tr -d ' ')" ] || fail "header too large: Content-Length $len for $(wc -c <"$TMPDIR_E2E/page.b") bytes"
r=$(raw "HEAD / HTTP/1.1\r\nHost: demo.test\r\nX-Request-Id: e2e-big-0001\r\nCookie: $big\r\n\r\n")
[ "$(status_of <<<"$r")" = 400 ] && [ "$(header_of content-length <<<"$r")" = "$len" ] && [ -z "$(sed '1,/^$/d' <<<"$r")" ] ||
  fail "HEAD with too large a header: $r"
r=$(client -s -D - -H 'Host: demo.test' -H 'Accept-Language: zh-CN' http://node:8443/ | tr -d '\r')
own_page 400 https-required "需要使用 HTTPS" 访客 <<<"$r" || fail "plain HTTP on the HTTPS port: $r"
r=$(page_of crs-block.test /api -X POST -H 'Content-Type: application/json' --data '{bad')
[ "$(head -1 <<<"$r")" = "400 waf-blocked text/html; charset=utf-8 no-store" ] && grep -q '<h1>Bad request</h1>' <<<"$r" ||
  fail "CRS 400 (request body that does not parse): $r"
WAIT_SECS=30 wait_for "CRS 400 in the access logs" logs_have '^site-crs-block 400 /api true [0-9,]*200002'
pass "nginx's own errors: built-in pages for refused requests and CRS 400s, HEAD without a body"

# Session affinity: the first response pins the client, the pin holds.
r=$(hv aff.test /echo)
cookie=$(cookie_of <<<"$r")
header_of set-cookie <<<"$r" | grep -Eq '^__ew_affinity=o[12]\.[0-9]+\.e2e-key-2\.[A-Za-z0-9_-]+; Path=/; Max-Age=120; HttpOnly; SameSite=Lax$' ||
  fail "affinity cookie: $(header_of set-cookie <<<"$r")"
! grep -qi '^x-edgeweir-affinity' <<<"$r" || fail "the internal affinity header reached the client"
pinned=$(header_of x-origin <<<"$r")
for _ in $(seq 1 8); do
  r=$(hv aff.test /echo -H "Cookie: $cookie")
  [ "$(header_of x-origin <<<"$r")" = "$pinned" ] || fail "the pin to port $pinned did not hold"
  [ -z "$(header_of set-cookie <<<"$r")" ] || fail "a valid pin was issued again"
done
origins=$(for _ in $(seq 1 12); do hv aff.test /echo | header_of x-origin; done | sort -u | wc -l | tr -d ' ')
[ "$origins" = 2 ] || fail "clients without a cookie all went to one origin"
pass "session affinity: one cookie, the pinned origin answers"

# Purge tasks from the console: by Cache-Tag (compared in lowercase) and
# by host.
task_done() { curl -fsS "$HELPER/task-result?id=$1" | grep -qx "TASK_STATE_SUCCEEDED - $2 0"; }
CACHE=MISS cache_is tags.test '/tagged?tags=e2e-task' || fail "tags.test first request for the tag purge task"
CACHE=MISS cache_is tags.test '/tagged?plain=2' || fail "tags.test first request for an untagged object"
CACHE=HIT cache_is tags.test '/tagged?tags=e2e-task' || fail "tagged object not cached"
task=$(curl -fsS -X POST "$HELPER/purge-tag?site=site-tags&tag=E2E-Task")
WAIT_SECS=30 wait_for "tag purge task $task" task_done "$task" 1
CACHE=MISS cache_is tags.test '/tagged?tags=e2e-task' || fail "the tag purge task did not move the tagged object"
CACHE=HIT cache_is tags.test '/tagged?plain=2' || fail "the tag purge task moved an untagged object"
CACHE=MISS cache_is keep.test '/host-purge' || fail "keep.test first request for the host purge"
CACHE=HIT cache_is tags.test '/tagged?plain=2' || fail "untagged object not cached"
task=$(curl -fsS -X POST "$HELPER/purge-host?site=site-tags&host=tags.test")
WAIT_SECS=30 wait_for "host purge task $task" task_done "$task" 1
CACHE=MISS cache_is tags.test '/tagged?plain=2' || fail "the host purge task did not move an object of the host"
CACHE=HIT cache_is keep.test '/host-purge' || fail "the host purge task moved an object of another host"
pass "purge tasks by Cache-Tag and by host"

# Sitemap prefetch: a gzipped index with a plain and a gzipped sitemap;
# only smap.test URLs, each in both device variants.
MOBILE_UA='Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148'
CACHE=MISS cache_is smap.test /page-0 || fail "smap.test not served"
task=$(curl -fsS -X POST "$HELPER/sitemap?site=site-smap&url=http://smap.test/sitemap-index.xml.gz&variants=desktop,mobile")
WAIT_SECS=60 wait_for "sitemap task $task" task_done "$task" 6
for path in /page-1 /page-2 '/page-3?v=1'; do
  CACHE=HIT cache_is smap.test "$path" || fail "sitemap prefetch did not cache $path (desktop)"
  CACHE=HIT cache_is smap.test "$path" -A "$MOBILE_UA" || fail "sitemap prefetch did not cache $path (mobile)"
done
CACHE=MISS cache_is smap.test /page-4 -A "$MOBILE_UA" || fail "a page the sitemap does not list was cached"
pass "sitemap prefetch: gzipped index followed, both device variants cached"

# Prefetches use the node's local listeners: Under Attack does not
# challenge them (ua.test) and the object is cached for visitors with a
# pass.
task=$(curl -fsS -X POST "$HELPER/prefetch?site=site-ua&url=http://ua.test/prefetched")
WAIT_SECS=30 wait_for "prefetch task $task" task_done "$task" 1
CACHE=HIT cache_is ua.test /prefetched -A 'e2e-browser' -H "Cookie: $pass_cookie" || fail "the Under Attack prefetch was not cached"
pass "prefetch under Under Attack: not challenged, cached"

# Active health check: a failing /health takes o2 (port 8083) out of
# rotation although it serves requests; a passing one brings it back.
origins_seen() { for _ in $(seq 1 20); do hv active.test "/echo?n=$RANDOM" | header_of x-origin; done | sort -u | tr '\n' ' '; }
only_8082() { [ "$(origins_seen)" = "8082 " ]; }
both_origins() { [ "$(origins_seen)" = "8082 8083 " ]; }
WAIT_SECS=10 wait_for "both active.test origins in rotation" both_origins
curl -fsS -X POST "$HELPER/health?port=8083&status=503" >/dev/null
active_is() { [ "$(curl -fsS "$HELPER/active-health")" = "$1" ]; }
WAIT_SECS=30 wait_for "o2 reported down by the active check" active_is "site-active o2 false upstream_status"
WAIT_SECS=10 wait_for "o2 out of rotation" only_8082
only_8082 || fail "o2 takes traffic while its active check fails"
curl -fsS -X POST "$HELPER/health?port=8083&status=200" >/dev/null
WAIT_SECS=30 wait_for "o2 healthy again" active_is ""
WAIT_SECS=10 wait_for "o2 back in rotation" both_origins
pass "active health check: a failing origin takes no traffic until its check passes again"

# rules-v2 (rules.test): functions in conditions and values, dynamic
# redirects and rewrites, bulk redirects, origin rules, config overrides,
# cache rule conditions and browser TTLs.
grep -qx rules-v2 <<<"$(curl -fsS "$HELPER/features")" || fail "rules-v2 not reported"
r=$(hv rules.test '/old/a/b?x=1&utm_source=z')
loc=$(header_of location <<<"$r")
[ "$(status_of <<<"$r")" = 301 ] && case "$loc" in */new/a/b\?x=1\&lang=zh%20CN) true ;; *) false ;; esac ||
  fail "dynamic redirect: $(status_of <<<"$r") $loc"
r=$(hv rules.test '/bulk-old?q=1')
loc=$(header_of location <<<"$r")
[ "$(status_of <<<"$r")" = 308 ] && case "$loc" in */bulk-new\?from=bulk\&q=1) true ;; *) false ;; esac ||
  fail "bulk redirect: $(status_of <<<"$r") $loc"
r=$(hv rules.test /bulk-host)
[ "$(status_of <<<"$r")" = 302 ] && [ "$(header_of location <<<"$r")" = https://example.test/host ] ||
  fail "host bulk redirect: $(status_of <<<"$r") $(header_of location <<<"$r")"
echoed=$(curl -fsS -H 'Host: rules.test' "$NODE/api/Item?drop=1")
grep -q '^GET /internal/Item?v=2 HTTP/1.1' <<<"$echoed" && grep -q '^Host: api.internal' <<<"$echoed" ||
  fail "rewrite to the api group with its Host: $echoed"
if grep -qi '^x-edgeweir' <<<"$echoed"; then fail "internal headers reached the api origin: $echoed"; fi
[ "$(curl -fsS -H 'Host: rules.test' "$NODE/port/x")" = "/port/x from 8083" ] || fail "port override"
[ "$(curl -fsS -H 'Host: rules.test' "$NODE/plain")" = "/plain from 8082" ] || fail "default group"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: rules.test' "$NODE/slow")
[ "$code" = 504 ] || fail "read timeout of 1 s against a 2.5 s origin: $code"
r=$(hv rules.test /ws -H 'Connection: Upgrade' -H 'Upgrade: websocket')
[ "$(status_of <<<"$r")" = 403 ] && [ "$(header_of x-edgeweir-error <<<"$r")" = websocket-disabled ] ||
  fail "config websocket=false: $(status_of <<<"$r") $(header_of x-edgeweir-error <<<"$r")"
r=$(hv rules.test /guarded -A e2e-browser)
[ "$(status_of <<<"$r")" = 403 ] && [ "$(header_of x-edgeweir-challenge <<<"$r")" = js ] ||
  fail "config under_attack=true: $(status_of <<<"$r") $(header_of x-edgeweir-challenge <<<"$r")"
[ "$(status_code rules.test)" = 200 ] || fail "rules.test without Under Attack"
r=$(hv rules.test /img/a.png)
[ "$(header_of x-cache <<<"$r")" = MISS ] && [ "$(header_of cache-control <<<"$r")" = max-age=600 ] || fail "browser TTL (MISS): $r"
r=$(hv rules.test /img/a.png)
[ "$(header_of x-cache <<<"$r")" = HIT ] && [ "$(header_of cache-control <<<"$r")" = max-age=600 ] || fail "browser TTL (HIT): $r"
r=$(hv rules.test /img/a.gif)
[ -z "$(header_of cache-control <<<"$r")" ] || fail "a rule without browser TTL set Cache-Control: $r"
curl -s -o /dev/null -H 'Host: rules.test' "$NODE/unsampled"
curl -s -o /dev/null -H 'Host: rules.test' "$NODE/sampled"
WAIT_SECS=30 wait_for "the sampled request in the access logs" sh -c "curl -fsS $HELPER/logs | grep -q '^site-rules 200 /sampled '"
if curl -fsS "$HELPER/logs" | grep -q '^site-rules .* /unsampled '; then fail "a request of a site sampling nothing was logged"; fi
pass "rules-v2: dynamic and bulk redirects, rewrite, origin group, Host, port and timeout, WebSocket, Under Attack, sampling, browser TTL"

# rules-v3 (v3.test): computed request headers (one skipped when invalid,
# logged once), response header lines added with append, the cache
# status, a User-Agent wildcard, a Cookie block with {{time}} and
# {{path}} in its page, a 303 with a computed query parameter and a
# redirect to a query parameter.
grep -qx rules-v3 <<<"$(curl -fsS "$HELPER/features")" || fail "rules-v3 not reported"
r=$(curl -s -D - -H 'Host: v3.test' -A 'curl/8 smoke' "$NODE/hdr?bad=a%0Ab" | tr -d '\r')
rid=$(header_of x-request-id <<<"$r")
[ -n "$rid" ] && grep -q "^X-Req: $rid\$" <<<"$r" || fail "x-req is not the request id $rid: $r"
grep -q '^X-Info: HTTP/1.1 http 80 curl/8 smoke$' <<<"$r" || fail "x-info (version, scheme, port, User-Agent): $r"
if grep -qi '^x-bad:' <<<"$r"; then fail "an invalid computed header value was sent: $r"; fi
[ "$(header_of link <<<"$r" | paste -sd'|' -)" = '</a.css>; rel=preload|</hdr>; rel=canonical' ] || fail "two Link lines: $r"
[ "$(header_of x-cache-status <<<"$r")" = MISS ] && [ "$(header_of x-ua-match <<<"$r")" = 1 ] || fail "cache status and UA wildcard (MISS): $r"
r=$(hv v3.test '/hdr?bad=a%0Ab' -A 'Mozilla/5.0')
[ "$(header_of x-cache-status <<<"$r")" = HIT ] && [ -z "$(header_of x-ua-match <<<"$r")" ] || fail "cache status and UA wildcard (HIT): $r"
[ "$(compose logs node 2>&1 | grep -c 'header value skipped site=site-v3 rule=bad')" = 1 ] || fail "the skipped header is not logged exactly once"
page=$(curl -s -D - -H 'Host: v3.test' -H 'Cookie: a=1; role=admin' "$NODE/x%3Cy" | tr -d '\r')
[ "$(status_of <<<"$page")" = 403 ] && grep -Eq '^<p>v3 403 at [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z for /x&lt;y</p>$' <<<"$page" ||
  fail "Cookie block with {{time}} and {{path}}: $page"
[ "$(status_code v3.test)" = 200 ] || fail "v3.test without the cookie"
r=$(hv v3.test '/login?next=/a%20b&next=x')
[ "$(status_of <<<"$r")" = 303 ] && case "$(header_of location <<<"$r")" in */signin\?next=%2Fa%2520b) true ;; *) false ;; esac ||
  fail "303 with a computed next: $(status_of <<<"$r") $(header_of location <<<"$r")"
r=$(hv v3.test '/go?to=dash')
[ "$(status_of <<<"$r")" = 302 ] && case "$(header_of location <<<"$r")" in */dash) true ;; *) false ;; esac ||
  fail "redirect to a query parameter: $(status_of <<<"$r") $(header_of location <<<"$r")"
pass "rules-v3: computed and skipped headers, Link lines, cache status, wildcard, Cookie block page, 303 and query parameter redirects"

# site-content-v1 (content.test, nox.test, maint.test, retry.test,
# noretry.test): cached Set-Cookie only on the fetched response, excluded
# cache key parameters, charset, body limits, gzip level and the largest
# compressed response, PURGE, error page classes and redirects, X-Cache,
# maintenance, origin tries and status retries; cache-zone-v1: the node's
# own cache size and the cache usage in heartbeats.
grep -qx site-content-v1 <<<"$(curl -fsS "$HELPER/features")" || fail "site-content-v1 not reported"
first=$(curl -s -D - -H 'Host: content.test' "$NODE/account/me" | tr -d '\r')
[ "$(header_of x-cache <<<"$first")" = MISS ] || fail "first /account/ request not a MISS: $first"
[ "$(header_of set-cookie <<<"$first" | paste -sd'|' -)" = 'sid=visitor-1; Path=/; HttpOnly|pref=a,b; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/' ] ||
  fail "the fetched response lacks its Set-Cookie lines: $first"
for _ in 1 2 3; do
  hit=$(curl -s -D - -H 'Host: content.test' -H 'Cookie: other=visitor' "$NODE/account/me" | tr -d '\r')
  [ "$(header_of x-cache <<<"$hit")" = HIT ] || fail "/account/ not cached: $hit"
  if grep -qi '^set-cookie:\|^x-edgeweir-set-cookie:\|visitor-1' <<<"$(sed '/^$/q' <<<"$hit")"; then
    fail "a cache hit carries another visitor's cookie: $hit"
  fi
done
grep -q '^account 1$' <<<"$hit" || fail "the cached body: $hit"
[ "$(curl -fsS -H 'Host: content.test' "$NODE/ck?id=1&utm_source=a" -o /dev/null -D - | tr -d '\r' | header_of x-cache)" = MISS ] || fail "/ck first not MISS"
[ "$(hv content.test '/ck?utm_medium=b&id=1&utm_source=z' | header_of x-cache)" = HIT ] || fail "utm_* parameters vary the cache key"
[ "$(hv content.test '/ck?id=2' | header_of x-cache)" = MISS ] || fail "other parameters must vary the cache key"
[ "$(hv content.test /plain | header_of content-type)" = 'text/plain; charset=GBK' ] || fail "charset: $(hv content.test /plain | header_of content-type)"
big=$(head -c 2000 /dev/zero | tr '\0' a)
[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: content.test' --data-binary "$big" "$NODE/form")" = 413 ] || fail "a body over the site's limit"
r=$(curl -s -D - -H 'Host: content.test' -H 'Accept-Language: en' --data-binary "$big" "$NODE/form" | tr -d '\r')
[ "$(header_of x-edgeweir-error <<<"$r")" = body-too-large ] && grep -q '<p>c4 413</p>' <<<"$r" || fail "413 page (4xx class): $r"
grep -q '^received 500 bytes$' <<<"$(curl -s -H 'Host: content.test' --data-binary "${big:0:500}" "$NODE/form")" || fail "a body within the limit"
grep -q '^received 2000 bytes$' <<<"$(curl -s -H 'Host: content.test' --data-binary "$big" "$NODE/upload/x")" || fail "the config rule lifts the limit under /upload/"
# Bodies without Content-Length (chunked here, HTTP/2 under G11) are read up to
# the site's own limit (the rule's under /upload/), not up to the largest limit
# of all sites (unlimited here: /upload/ has none): nginx answers 413 as soon as
# the limit is passed, and the client has sent a fraction of the body.
chunked() { head -c "$1" /dev/zero | curl -s -m 60 -X POST -T - -o "$TMPDIR_E2E/chunked.body" -w '%{http_code} %{size_upload}' \
  -H 'Transfer-Encoding: chunked' "${@:2}"; }
grep -q '^received 1024 bytes$' <<<"$(head -c 1024 /dev/zero | curl -s -H 'Host: content.test' -H 'Transfer-Encoding: chunked' --data-binary @- "$NODE/form")" || fail "a chunked body at the limit"
read -r code sent <<<"$(chunked 1025 -H 'Host: content.test' "$NODE/form")"
[ "$code" = 413 ] && grep -q '<p>c4 413</p>' "$TMPDIR_E2E/chunked.body" || fail "a chunked body over the limit: $code, $(cat "$TMPDIR_E2E/chunked.body")"
read -r code sent <<<"$(chunked 52428800 -H 'Host: content.test' "$NODE/form")"
[ "$code" = 413 ] && [ "$sent" -lt 16777216 ] || fail "a 50 MiB chunked body was read up to the largest limit of all sites: $code, $sent bytes sent"
grep -q '<p>c4 413</p>' "$TMPDIR_E2E/chunked.body" || fail "413 page of a chunked body over the limit"
read -r code sent <<<"$(chunked 20971520 -H 'Host: content.test' "$NODE/upload/x")"
[ "$code" = 200 ] && [ "$sent" -ge 20971520 ] || fail "a 20 MiB chunked body under /upload/ (the rule lifts the limit): $code, $sent bytes sent"
read -r code sent <<<"$(chunked 5242880 -H 'Host: demo.test' "$NODE/anything")"
[ "$code" = 200 ] || fail "a 5 MiB chunked body to a site with the default limit: $code"
pass "bodies without Content-Length: read up to the site's own limit (413 at once past it), a rule's limit, none, the default"
compose exec -T node grep -q 'gzip_comp_level 9;' /var/lib/edgeweir-node/nginx/conf/nginx.conf || fail "gzip_comp_level 9 not rendered"
[ "$(hv content.test /text/1500 -H 'Accept-Encoding: gzip' | header_of content-encoding)" = gzip ] || fail "1500 bytes not compressed"
[ -z "$(hv content.test /text/5000 -H 'Accept-Encoding: gzip' | header_of content-encoding)" ] || fail "5000 bytes compressed over the largest length"
pass "content: Set-Cookie only on the fetched response, excluded utm_* parameters, charset, body limits, gzip level and largest length"

r=$(curl -s -D - -X PURGE -H 'Host: content.test' -H "X-Purge-Key: $PURGE_KEY" "$NODE/purge/me?x=1" | tr -d '\r')
[ "$(status_of <<<"$r")" = 202 ] && grep -q '"task_id":"purge-1"' <<<"$r" || fail "PURGE with the key: $r"
# content.test forces charset GBK; the node's own answer keeps its type.
[ "$(header_of content-type <<<"$r")" = application/json ] || fail "the site's charset reached the PURGE answer: $r"
grep -q '"url":"http://content.test/purge/me?x=1"' <<<"$(curl -fsS "$HELPER/purges")" || fail "the purge did not reach the console: $(curl -fsS "$HELPER/purges")"
r=$(curl -s -D - -X PURGE -H 'Host: content.test' -H 'X-Purge-Key: wrong-key-0123456789' "$NODE/purge/me" | tr -d '\r')
[ "$(status_of <<<"$r")" = 403 ] && [ "$(header_of x-edgeweir-error <<<"$r")" = purge-key-invalid ] || fail "PURGE with a wrong key: $r"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X PURGE -H 'Host: content.test' "$NODE/x")" = 403 ] || fail "PURGE without a key"
[ "$(curl -fsS "$HELPER/purges" | grep -o '"url"' | wc -l | tr -d ' ')" = 1 ] || fail "refused PURGE requests reached the console"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X PURGE -H 'Host: demo.test' "$NODE/")" != 202 ] || fail "PURGE on a site without the method"
# 40 at once: more than 20 within one second.
codes=$(seq 1 40 | xargs -P 40 -I{} curl -s -o /dev/null -w '%{http_code}\n' -X PURGE -H 'Host: content.test' -H 'X-Purge-Key: wrong-key-0123456789' "$NODE/x" | sort | uniq -c)
grep -q ' 429$' <<<"$codes" || fail "PURGE is not rate limited per site: $codes"
pass "PURGE: 202 and a cluster purge with the key, 403 without, rate limited"

r=$(curl -s -D - -H 'Host: content.test' "$NODE/status/404" | tr -d '\r')
[ "$(status_of <<<"$r")" = 302 ] && [[ "$(header_of location <<<"$r")" =~ ^/nf\?s=404\&id=[0-9a-f]{32}$ ]] || fail "404 redirect page: $r"
r=$(curl -s -D - -H 'Host: content.test' "$NODE/status/410" | tr -d '\r')
[ "$(status_of <<<"$r")" = 410 ] && grep -q '<p>c4 410</p>' <<<"$r" || fail "4xx class page for an origin 410: $r"
r=$(curl -s -D - -H 'Host: content.test' "$NODE/status/500" | tr -d '\r')
[ "$(status_of <<<"$r")" = 200 ] && grep -q '<p>c5 500</p>' <<<"$r" && [ "$(header_of x-edgeweir-error <<<"$r")" = origin-error ] || fail "5xx class page sent as 200: $r"
[ -z "$(hv nox.test / | header_of x-cache)" ] || fail "nox.test sends X-Cache"
[ -n "$(hv demo.test / | header_of x-cache)" ] || fail "demo.test lost X-Cache"
pass "error pages: 4xx and 5xx classes, a redirect with placeholders, a replaced status; X-Cache hidden per site"

r=$(curl -s -D - -H 'Host: maint.test' -H 'Accept-Language: zh-CN' "$NODE/" | tr -d '\r')
[ "$(status_of <<<"$r")" = 503 ] && [ "$(header_of retry-after <<<"$r")" = 30 ] && [ "$(header_of x-edgeweir-error <<<"$r")" = maintenance ] &&
  [ "$(header_of cache-control <<<"$r")" = no-store ] && grep -q '<p>maint 503</p>' <<<"$r" || fail "maintenance page: $r"
[ "$(status_code maint.test)" = 503 ] || fail "maintenance again"
[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: maint.test' "$NODE/open/x")" = 200 ] || fail "an allowed path during maintenance"
pass "maintenance: 503 with the page and Retry-After, allowed paths pass"

fails() { for _ in $(seq 1 12); do curl -s -o /dev/null -w '%{http_code}\n' -H "Host: $1" "$NODE/fail8082"; done | grep -c '^502$' || true; }
[ "$(fails retry.test)" = 0 ] || fail "retry.test passed a 502 on"
n=$(fails noretry.test)
[ "$n" -ge 3 ] || fail "noretry.test retried 502 responses ($n of 12 were 502)"
pass "origin tries: 502 retried on another origin, or not (status_retry_disabled: $n of 12)"

WAIT_SECS=60 wait_for "cache usage in a heartbeat" sh -c "curl -fsS '$HELPER/cache-usage' | grep -q '\"name\":\"default\"'"
usage=$(curl -fsS "$HELPER/cache-usage")
grep -q '"max":268435456' <<<"$usage" && ! grep -q '"used":0[,}]' <<<"$usage" || fail "cache usage: $usage"
rev=$(curl -fsS -X POST "$HELPER/cache-size?mb=1024")
wait_for "revision $rev with this node's cache size" applied_is "$rev APPLY_STATE_APPLIED"
compose exec -T node grep -q 'max_size=1024m' /var/lib/edgeweir-node/nginx/conf/nginx.conf || fail "the node's own cache size not rendered"
WAIT_SECS=60 wait_for "cache usage with the node's size" sh -c "curl -fsS '$HELPER/cache-usage' | grep -q '\"max\":1073741824'"
rev=$(curl -fsS -X POST "$HELPER/cache-size?mb=0")
wait_for "revision $rev with the zone's size" applied_is "$rev APPLY_STATE_APPLIED"
pass "cache zones: usage reported, the node's own size applied with a reload and dropped again"

# HTTP/2 to origins (origin-http2-v1): with prior knowledge and over TLS
# (ALPN h2), cached like any request, WebSocket still over HTTP/1.1, no
# fallback for an origin without HTTP/2, health probes over HTTP/2.
curl -fsS "$HELPER/features" | grep -qx origin-http2-v1 || fail "origin-http2-v1 not announced"
r=$(curl -fsS -H 'Host: h2.test' "$NODE/proto")
[ "$r" = "HTTP/2.0 h2.test -" ] || fail "h2.test: the origin saw '$r', want HTTP/2 with prior knowledge"
[ "$(x_cache_path h2.test /proto)" = HIT ] || fail "h2.test: an HTTP/2 origin's response is not cached"
r=$(curl -fsS -H 'Host: h2tls.test' "$NODE/proto")
[ "$r" = "HTTP/2.0 h2tls.test h2" ] || fail "h2tls.test: the origin saw '$r', want HTTP/2 over TLS (ALPN h2)"
# Request bodies: one with a length (over the edge's in-memory buffer) and
# a chunked one.
r=$(head -c 300000 /dev/zero | curl -fsS -H 'Host: h2.test' --data-binary @- "$NODE/body")
[ "$r" = "HTTP/2.0 300000" ] || fail "POST with a body to an HTTP/2 origin: '$r'"
r=$(head -c 70000 /dev/zero | curl -fsS -H 'Host: h2.test' -H 'Transfer-Encoding: chunked' --data-binary @- "$NODE/body")
[ "$r" = "HTTP/2.0 70000" ] || fail "chunked POST to an HTTP/2 origin: '$r'"
r=$(curl -fsS "$HELPER/ws?host=h2.test")
[ "$r" = "ws HTTP/1.1 hello" ] || fail "WebSocket on an HTTP/2 site: '$r', want the origin to see HTTP/1.1"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: h2bad.test' "$NODE/proto")
[ "$code" = 502 ] || fail "h2bad.test (origin without HTTP/2): $code, want 502"
WAIT_SECS=30 wait_for "HTTP/2 health probes" sh -c "curl -fsS $HELPER/h2-probes | grep -q '^HTTP/2.0 [1-9]'"
if curl -fsS "$HELPER/h2-probes" | grep -q '^HTTP/1.1 '; then fail "an HTTP/2 pool was probed over HTTP/1.1: $(curl -fsS "$HELPER/h2-probes")"; fi
WAIT_SECS=30 wait_for "h2bad.test's origin reported failing" origin_health_has "^site-h2bad o1 connect_failed "
pass "HTTP/2 to origins: h2c and h2 over TLS, cached, request bodies, WebSocket over HTTP/1.1, no fallback, health probes over HTTP/2"

# An origin that only speaks h2c answers an HTTP/1.1 request with an HTTP/2
# frame, which is no HTTP/1.x response: nginx would take the bytes for an
# HTTP/0.9 body, and the edge would pass them on after keepalive_timeout
# (65 s) without closing the connection. The edge answers 502 at once,
# whether the origin closes the connection (h2only.test) or keeps it open
# (h2idle.test), and the origin counts as failing.
for host in h2only.test h2idle.test; do
  start=$SECONDS
  curl -s --max-time 30 -o "$TMPDIR_E2E/h2c-only.body" -D "$TMPDIR_E2E/h2c-only.hdr" -H "Host: $host" "$NODE/proto" || true
  took=$((SECONDS - start))
  r=$(tr -d '\r' <"$TMPDIR_E2E/h2c-only.hdr")
  [ "$(status_of <<<"$r")" = 502 ] || fail "$host (origin that only speaks h2c): $(head -n1 <<<"$r"), want 502"
  [ "$(header_of x-edgeweir-error <<<"$r")" = origin-unreachable ] || fail "$host: X-Edgeweir-Error '$(header_of x-edgeweir-error <<<"$r")', want origin-unreachable"
  [ "$took" -le 10 ] || fail "$host: the 502 took $took s, want at once"
  if grep -q -a -P '\x00' "$TMPDIR_E2E/h2c-only.body"; then fail "$host: the origin's HTTP/2 bytes reached the client"; fi
  WAIT_SECS=30 wait_for "$host's origin reported failing" origin_health_has "^site-${host%.test} o1 - no valid HTTP/1.x response"
done
pass "an origin that only speaks h2c: 502 at once (closing or holding the connection), none of its bytes passed on, the origin reported failing"

# gRPC end to end over h2c on the plain listener: unary, bidirectional
# streaming (each message waits for the echo of the one before), error
# trailers and a trailers-only response, to HTTP and TLS origins; the CRS
# of grpc.test still inspects its other requests; h2c to a site without
# gRPC is misdirected (421).
r=$(curl -fsS "$HELPER/grpc?host=grpc.test")
grep -qx 'unary 200 0 echo:hello proto=HTTP/2.0 host=grpc.test te=trailers alpn=-' <<<"$r" || fail "gRPC unary: $r"
grep -qx 'bidi 3 0' <<<"$r" || fail "gRPC bidirectional streaming: $r"
grep -qx 'fail 200 5 no such thing' <<<"$r" || fail "gRPC error trailers: $r"
grep -qx 'unknown 200 12' <<<"$r" || fail "gRPC trailers-only response: $r"
r=$(curl -fsS "$HELPER/grpc?host=grpctls.test")
grep -qx 'unary 200 0 echo:hello proto=HTTP/2.0 host=grpctls.test te=trailers alpn=h2' <<<"$r" || fail "gRPC to a TLS origin: $r"
grep -qx 'bidi 3 0' <<<"$r" || fail "gRPC bidirectional streaming to a TLS origin: $r"
[ "$(crs grpc.test "$NODE/search?q=%3Cscript%3Ealert(5)%3C%2Fscript%3E")" = "403 - waf-blocked" ] || fail "grpc.test: the CRS does not inspect requests that are not gRPC"
code=$(curl -s -o /dev/null -w '%{http_code}' --http2-prior-knowledge -H 'Host: compress.test' "$NODE/")
[ "$code" = 421 ] || fail "h2c to a site without gRPC: $code, want 421"
pass "gRPC end to end: unary, bidirectional streaming, error trailers and a trailers-only status over h2c, to HTTP and TLS origins; the CRS skips gRPC only"

# Heartbeats carry host metrics (metrics-v1); the data plane reports its
# connections.
read -r cpu _ mem_total mem_used _ _ <<<"$(curl -fsS "$HELPER/metrics")"
[ "$mem_total" -gt 0 ] && [ "$mem_used" -gt 0 ] && [ "$mem_used" -le "$mem_total" ] &&
  awk -v c="$cpu" 'BEGIN { exit !(c >= 0 && c <= 100) }' || fail "host metrics: $(curl -fsS "$HELPER/metrics")"
curl -fsS "$HELPER/features" | grep -qx metrics-v1 || fail "metrics-v1 not announced"
curl -fsS "$HELPER/features" | grep -qx probe-health-v1 || fail "probe-health-v1 not announced"
control GET /v1/status | grep -q '"connections_active":[0-9]' || fail "no connections_active in the data plane status: $(control GET /v1/status)"
pass "heartbeats carry host metrics ($(curl -fsS "$HELPER/metrics")), probe-health-v1 and metrics-v1 announced"

# The node probes its peer (its own address under another node id) while
# the console lets it, and never itself.
curl -fsS -X POST "$HELPER/probe-node?enabled=true" >/dev/null
WAIT_SECS=60 wait_for "a probe round of the node" sh -c "curl -fsS $HELPER/probe-results | grep -q '^node-e2e '"
results=$(curl -fsS "$HELPER/probe-results")
probed() { grep -Eq "^$1 $2 $3 $4 3 $5 $6 $7\$" <<<"$results" || fail "no result '$*' in: $results"; }
for prober in node-e2e; do
  probed "$prober" node-peer tcp 9 3 0 refused
  probed "$prober" node-peer http 80 0 '[1-9][0-9]*' -
  probed "$prober" node-peer tcp 80 0 '[1-9][0-9]*' -
  probed "$prober" node-peer http 8081 0 '[1-9][0-9]*' -
  probed "$prober" node-peer https 8443 0 '[1-9][0-9]*' -
done
if grep -q '^node-e2e node-e2e ' <<<"$results"; then fail "the node probed itself: $results"; fi
curl -fsS -X POST "$HELPER/probe-node?enabled=false" >/dev/null
node_logged() { local l; l=$(compose logs node); grep -q "$1" <<<"$l"; }
WAIT_SECS=30 wait_for "the node stops probing" node_logged 'stopped probing the other nodes'
pass "node as a probe: HTTP, PROXY protocol, HTTPS and TCP of its peer, refused port lost, never itself"

# `edgeweir-node probe`: enrolls with a probe token (key 0600) and reports.
PROBE_TOKEN=$(curl -fsS "$HELPER/probe-token")
compose exec -T -e EDGEWEIR_TOKEN="$PROBE_TOKEN" node timeout --preserve-status 8 edgeweir-node probe \
  --server https://console:8443 --ca-sha256 "$PIN" --state-dir /tmp/edgeweir-probe-e2e
results=$(curl -fsS "$HELPER/probe-results")
probed probe-1 node-e2e http 80 0 '[1-9][0-9]*' -
probed probe-1 node-peer tcp 9 3 0 refused
probed probe-1 node-peer https 8443 0 '[1-9][0-9]*' -
probed probe-1 node-peer http 8081 0 '[1-9][0-9]*' -
key_mode=$(compose exec -T node stat -c '%a' /tmp/edgeweir-probe-e2e/probe.key)
[ "$key_mode" = 600 ] || fail "probe.key mode $key_mode"
pass "edgeweir-node probe: enrolled (probe.key 0600) and reported a round"

# Layer-4 applications (l4-v1). The helper in the console container
# connects to the node's stream ports inside the compose network.
grep -qx l4-v1 <<<"$(curl -fsS "$HELPER/features")" || fail "l4-v1 not reported"
l4() { local what=$1; shift; local args=(-G); for a in "$@"; do args+=(--data-urlencode "$a"); done; curl -fsS "${args[@]}" "$HELPER/l4/$what"; }
reloads() { compose logs node | grep -c "nginx configuration installed and reloaded" || true; }
conf_id() { control GET /v1/status | sed -n 's/.*"conf_id":"\([0-9a-f]*\)".*/\1/p'; }
compose exec -T node grep -q '^stream {' /var/lib/edgeweir-node/nginx/conf/nginx.conf || fail "nginx.conf has no stream block"
r=$(l4 tcp port=9100 send=hello-l4)
[ "$r" = hello-l4 ] || fail "TCP echo through the node: '$r'"
[ "$(l4 tcp port=9100 send=NAME)" = a ] || fail "TCP 9100 not served by the echo origin a"
r=$(control GET /v1/l4)
grep -q '"app_id":"l4-echo"[^}]*"origin_id":"dead"\|"origin_id":"dead"[^}]*"app_id":"l4-echo"' <<<"$r" ||
  fail "the dead origin (weight 100) was not tried and held down: $r"
r=$(l4 udp port=9100 send=dgram-1)
[ "$r" = dgram-1 ] || fail "UDP echo through the node: '$r'"
r=$(l4 pp port=9101 version=1)
case "$r" in "ok "*) ;; *) fail "PROXY protocol v1 (nginx): $r" ;; esac
r=$(l4 pp port=9102 version=2)
case "$r" in "ok "*) ;; *) fail "PROXY protocol v2 (nginx): $r" ;; esac
r=$(l4 pp port=9103 version=2 pp=203.0.113.5)
[ "$r" = "ok 203.0.113.5:40000 192.0.2.9:443" ] || fail "PROXY protocol v2 relay with the client's address from the PROXY header: $r"
pass "layer 4: TCP and UDP echo, dead origin retried past and held down, PROXY v1 and v2 (nginx and relay) at the origin"
r=$(l4 tcp port=9103 pp=198.51.100.66 send=x)
[ "$r" = closed ] || fail "a blocked client address (from the PROXY header) got '$r'"
r=$(l4 tcp port=9103 pp=198.51.100.67 send=x lines=2)
grep -q '"source":"198.51.100.67"' <<<"$r" || fail "a neighbouring address was refused: $r"
r=$(l4 limit)
[ "$r" = ok ] || fail "connection limit: $r"
pass "layer 4: block list and connection limit close the connection"

r=$(curl -fsS -X POST "$HELPER/l4/long?op=open")
[ "$r" = ok ] || fail "long connection: $r"
reloads_before=$(reloads)
conf_before=$(conf_id)
rev=$(curl -fsS -X POST "$HELPER/l4/add-port")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(reloads)" -eq "$((reloads_before + 1))" ] && [ "$(conf_id)" != "$conf_before" ] || fail "a new layer-4 port did not reload nginx once"
r=$(l4 tcp port=9105 send=extra)
[ "$r" = extra ] || fail "the new port 9105: '$r'"
r=$(curl -fsS -X POST "$HELPER/l4/long?op=check")
[ "$r" = ok ] || fail "the long connection did not survive the reload: $r"
pass "layer 4: a new port reloads nginx, the long connection opened before keeps working"
reloads_before=$(reloads)
conf_before=$(conf_id)
rev=$(curl -fsS -X POST "$HELPER/l4/hot")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
r=$(l4 tcp port=9100 send=NAME)
[ "$r" = b ] || fail "the changed origin of TCP 9100 does not answer: '$r'"
[ "$(reloads)" = "$reloads_before" ] && [ "$(conf_id)" = "$conf_before" ] || fail "an origin change reloaded nginx"
r=$(curl -fsS -X POST "$HELPER/l4/long?op=check")
[ "$r" = ok ] || fail "the long connection did not survive the hot update: $r"
pass "layer 4: an origin change applies to new connections without a reload"

# G10 (domains-v2, unknown-host-v1): suffixes of any depth (the longest
# wins), whole-host patterns, nginx's server names for them, unknown hosts
# closed (444), node IP access and requests without Host handed to the
# default site (also over HTTPS without SNI), offline suffixes keep their
# page, and scan protection bans the 11th unknown host request of a client
# at platform scope and reports it.
rev=$(curl -fsS -X POST "$HELPER/g10")
WAIT_SECS=60 wait_for "G10 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
g10_site() { curl -s -H "Host: $1" "$NODE${2:-/}" | tr -d '\r' | sed -n 's/^X-G10-Site: //Ip'; }
[ "$(g10_site exact.sfx.test)" = site-sfx ] || fail "exact name of the suffix site"
[ "$(g10_site a.b.sfx.test)" = site-sfx ] || fail "a subdomain two levels down a suffix"
[ "$(g10_site x.deep.sfx.test)" = site-sfx-deep ] || fail "the longer suffix does not win"
[ "$(g10_site api7.re.test)" = site-re ] || fail "the pattern site"
[ "$(g10_site 10.20.30.40)" = site-default ] || fail "node IP access is not handed to the default site"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: sfx.test' "$NODE/" || true)
[ "$code" = 000 ] || fail "the apex of a suffix is no subdomain: got $code, want a closed connection"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: apix.re.test' "$NODE/" || true)
[ "$code" = 000 ] || fail "a host the pattern does not match: got $code"
no_host=$(exec 3<>"/dev/tcp/127.0.0.1/${E2E_NODE_PORT:-28080}"; printf 'GET / HTTP/1.0\r\n\r\n' >&3; cat <&3)
grep -qi '^X-G10-Site: site-default' <<<"$(tr -d '\r' <<<"$no_host")" || fail "a request without Host is not handed to the default site"
no_sni=$(curl -fsS "$HELPER/tls-health?sni=&path=/&host=10.20.30.40")
case "$no_sni" in "health.edgeweir.invalid 200 "*) ;; *) fail "HTTPS by node IP without SNI: $no_sni" ;; esac
r=$(page_of x.y.gone-sfx.test /)
[ "$(head -1 <<<"$r" | cut -d' ' -f1-2)" = "503 site-disabled" ] || fail "offline suffix host: $r"
conf=$(compose exec -T node cat /var/lib/edgeweir-node/nginx/conf/nginx.conf)
grep -q 'lua_regex_cache_max_entries' <<<"$conf" || fail "nginx.conf has no regex cache for the host patterns"
grep -qF 'server_name ~^[^.].*\.deep\.sfx\.test$;' <<<"$conf" || fail "nginx.conf has no server for the suffix"
grep -qF 'server_name "~(?-i)^(?!.{254})(?:api\d+\.re\.test)$";' <<<"$conf" || fail "nginx.conf has no server for the pattern"
# Unknown hosts to the default site, node IP access closed: the default
# site's server is the default_server, yet a request without Host goes to
# the generic server ($host "_", node IP access), not the default site.
rev=$(curl -fsS -X POST "$HELPER/g10?unknown_host=site&ip_access=close")
WAIT_SECS=60 wait_for "G10 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
grep -qF 'server_name _ "" "~^(?:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|\[.*)$"' <<<"$(compose exec -T node cat /var/lib/edgeweir-node/nginx/conf/nginx.conf)" || fail "the generic server does not take requests without Host and IP hosts"
no_host=$(exec 3<>"/dev/tcp/127.0.0.1/${E2E_NODE_PORT:-28080}"; printf 'GET / HTTP/1.0\r\n\r\n' >&3; cat <&3 || true)
[ -z "$no_host" ] || fail "a request without Host was answered although node IP access is closed: $(head -1 <<<"$no_host")"
[ "$(g10_site nope2.g10.test)" = site-default ] || fail "the unknown host is not handed to the default site"
rev=$(curl -fsS -X POST "$HELPER/g10")
WAIT_SECS=60 wait_for "G10 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
for _ in $(seq 1 10); do pp_request nope.g10.test 198.51.100.77 / >/dev/null || true; done
[ "$(pp_status demo.test 198.51.100.77)" = 200 ] || fail "banned before the threshold"
pp_request nope.g10.test 198.51.100.77 / >/dev/null || true
WAIT_SECS=10 wait_for "scan ban of 198.51.100.77" pp_banned demo.test 198.51.100.77
[ "$(pp_status demo.test 198.51.100.78)" = 200 ] || fail "the scan ban hit another address"
auto_ban() { curl -fsS "$HELPER/auto-bans" | grep -q "^platform - 198.51.100.77/32 unknown_host_scan unknown_host_requests 11/10$"; }
WAIT_SECS=30 wait_for "scan ban reported" auto_ban
rev=$(curl -fsS -X POST "$HELPER/g10?enabled=false")
WAIT_SECS=60 wait_for "base revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(status_code nope.g10.test)" = 404 ] || fail "unknown hosts did not get the page again"
pass "G10: suffix and pattern hosts, unknown hosts closed, node IP access to the default site, scan protection"

# G11 (multi-certificate-v1, client-cert-v1, session resumption, ADR-0037):
# openssl s_client of the node image (Debian bookworm, OpenSSL 3.0) against
# the HTTPS listener :8443 from inside the node container. site-g11a has an
# ECDSA and an RSA certificate for a.g11.test and a third for b.g11.test,
# site-g11c one for c.g11.test and c2.g11.test, site-g11m requires client
# certificates of the e2e client CA and forwards them (g11.go).
rev=$(curl -fsS -X POST "$HELPER/g11")
WAIT_SECS=60 wait_for "G11 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
# cert_of SNI [s_client options]: "<CN> <public key algorithm>" of the
# certificate the node presents.
cert_of() {
  local sni=$1; shift
  compose exec -T node sh -c 'sni=$1; shift; openssl s_client -connect 127.0.0.1:8443 -servername "$sni" "$@" </dev/null 2>/dev/null | openssl x509 -noout -subject -text 2>/dev/null' sh "$sni" "$@" |
    tr -d '\r' | awk '/^subject=/{sub(/.*CN ?= ?/, ""); cn=$0} /Public Key Algorithm:/{alg=$NF} END{print cn, alg}'
}
[ "$(cert_of a.g11.test)" = "a.g11.test id-ecPublicKey" ] || fail "a default client did not get the ECDSA certificate: $(cert_of a.g11.test)"
[ "$(cert_of b.g11.test)" = "b.g11.test id-ecPublicKey" ] || fail "the second name of the site did not get its own certificate: $(cert_of b.g11.test)"
r=$(cert_of a.g11.test -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 -sigalgs rsa_pss_rsae_sha256:rsa_pkcs1_sha256)
[ "$r" = "a.g11.test rsaEncryption" ] || fail "an RSA-only TLS 1.2 client did not get the RSA certificate: $r"
r=$(cert_of a.g11.test -tls1_3 -sigalgs rsa_pss_rsae_sha256)
[ "$r" = "a.g11.test rsaEncryption" ] || fail "an RSA-only TLS 1.3 client did not get the RSA certificate: $r"
r=$(cert_of a.g11.test -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256)
[ "$r" = "a.g11.test id-ecPublicKey" ] || fail "an ECDSA TLS 1.2 client did not get the ECDSA certificate: $r"
pass "G11: two certificates of different names, ECDSA or RSA by the client's ClientHello"

# Request bodies over HTTP/2 have no Content-Length either: a.g11.test's limit
# (2048 bytes) stops the read, a 64 MiB body is mostly never sent.
r=$(curl -fsS "$HELPER/h2-body?host=a.g11.test&size=2048")
[ "${r%% *}" = 200 ] && grep -q ' HTTP/2.0 sent 2048 ' <<<"$r" || fail "an HTTP/2 body at the limit: $r"
r=$(curl -fsS "$HELPER/h2-body?host=a.g11.test&size=2049")
[ "${r%% *}" = 413 ] && grep -q ' HTTP/2.0 .* body-too-large$' <<<"$r" || fail "an HTTP/2 body over the limit: $r"
r=$(curl -fsS "$HELPER/h2-body?host=a.g11.test&size=67108864")
read -r code _ _ sent _ <<<"$r"
[ "$code" = 413 ] && [ "$sent" -lt 16777216 ] || fail "a 64 MiB HTTP/2 body was read up to the largest limit of all sites: $r"
pass "G11: HTTP/2 bodies without Content-Length are read up to the site's own limit (413 at once past it)"

# https_req SNI HOST PATH [s_client options]: the response to one request
# over TLS (with the visitor's own X-Client-* headers). -brief sends the
# connection summary to stderr: stdout is the response alone (s_client's
# session printouts would interleave with it).
https_req() {
  local sni=$1 host=$2 path=$3; shift 3
  compose exec -T node sh -c 'sni=$1 host=$2 path=$3; shift 3
    printf "GET %s HTTP/1.1\r\nHost: %s\r\nX-Client-Verify: FORGED\r\nX-Client-Cert-Subject: CN=forged\r\nX-Client-Cert-SHA256: forged\r\nX-Client-Cert-Serial: 00\r\nConnection: close\r\n\r\n" "$path" "$host" |
      openssl s_client -connect 127.0.0.1:8443 -servername "$sni" -brief -ign_eof "$@" 2>/dev/null' sh "$sni" "$host" "$path" "$@" | tr -d '\r'
}
status_line() { grep -m1 '^HTTP/1.1 ' | cut -d' ' -f2; }
CLIENT="-cert /etc/edgeweir-e2e/g11-client.crt -key /etc/edgeweir-e2e/g11-client.key"
ROGUE="-cert /etc/edgeweir-e2e/g11-rogue.crt -key /etc/edgeweir-e2e/g11-rogue.key"
r=$(https_req m.g11.test m.g11.test /no-cert)
[ "$(status_line <<<"$r")" = 403 ] && grep -qi '^X-Edgeweir-Error: client-cert-required$' <<<"$r" || fail "no client certificate: $(status_line <<<"$r")"
# shellcheck disable=SC2086
r=$(https_req m.g11.test m.g11.test /rogue $ROGUE)
[ "$(status_line <<<"$r")" = 403 ] && grep -qi '^X-Edgeweir-Error: client-cert-required$' <<<"$r" || fail "a certificate of another CA: $(status_line <<<"$r")"
code=$(curl -s -o /dev/null -D - -H 'Host: m.g11.test' "$NODE/plain" | tr -d '\r')
[ "$(status_line <<<"$code")" = 403 ] && grep -qi '^X-Edgeweir-Error: client-cert-required$' <<<"$code" || fail "plain HTTP to a site that requires client certificates: $(head -1 <<<"$code")"
client_sha=$(compose exec -T node sh -c 'openssl x509 -in /etc/edgeweir-e2e/g11-client.crt -outform der | sha256sum | cut -d" " -f1' | tr -d '\r')
client_serial=$(compose exec -T node openssl x509 -in /etc/edgeweir-e2e/g11-client.crt -noout -serial | tr -d '\r' | cut -d= -f2)
# shellcheck disable=SC2086
r=$(https_req m.g11.test m.g11.test /with-cert $CLIENT)
[ "$(status_line <<<"$r")" = 200 ] || fail "a valid client certificate: $(status_line <<<"$r")"
grep -qi '^X-Client-Verify: SUCCESS$' <<<"$r" || fail "the origin did not get X-Client-Verify: SUCCESS: $(grep -i '^X-Client' <<<"$r")"
grep -qix "X-Client-Cert-Sha256: $client_sha" <<<"$r" || fail "X-Client-Cert-SHA256 is not $client_sha: $(grep -i '^X-Client' <<<"$r")"
grep -qix 'X-Client-Cert-Subject: CN=e2e-client,OU=Ops' <<<"$r" || fail "X-Client-Cert-Subject: $(grep -i '^X-Client' <<<"$r")"
grep -qix "X-Client-Cert-Serial: $client_serial" <<<"$r" || fail "X-Client-Cert-Serial is not $client_serial: $(grep -i '^X-Client' <<<"$r")"
if grep -qi 'forged\|: 00$' <<<"$(grep -i '^X-Client' <<<"$r")"; then fail "the visitor's X-Client-* headers reached the origin: $(grep -i '^X-Client' <<<"$r")"; fi
r=$(https_req c.g11.test c.g11.test /strip)
[ "$(status_line <<<"$r")" = 200 ] || fail "c.g11.test: $(status_line <<<"$r")"
if grep -qi '^X-Client-' <<<"$r"; then fail "a site without client certificates passed X-Client-* on: $(grep -i '^X-Client' <<<"$r")"; fi
r=$(curl -s -H 'Host: demo.test' -H 'X-Client-Verify: SUCCESS' -H 'X-Client-Cert-Subject: CN=forged' "$NODE/g11-strip")
if grep -qi '^X-Client-' <<<"$(tr -d '\r' <<<"$r")"; then fail "plain HTTP passed the visitor's X-Client-* on"; fi
pass "G11: client certificates required (403 without one or from another CA, plain HTTP too), forwarded to the origin, the visitor's X-Client-* removed"

# sess SNI FILE out|in [s_client options]: "New, TLSv1.x" or "Reused,
# TLSv1.x" (stdin stays open a second: TLS 1.3 tickets come after the
# handshake).
sess() {
  local sni=$1 file=$2 mode=$3; shift 3
  compose exec -T node sh -c 'sni=$1 file=$2 mode=$3; shift 3; (sleep 1; echo Q) | openssl s_client -connect 127.0.0.1:8443 -servername "$sni" -sess_$mode "$file" "$@" 2>&1' sh "$sni" "$file" "$mode" "$@" |
    tr -d '\r' | grep -Eo '^(New|Reused), TLSv1\.[23]' | head -1
}
conf=$(compose exec -T node cat /var/lib/edgeweir-node/nginx/conf/nginx.conf)
grep -qF 'ssl_session_cache shared:edgeweir_tls:16m;' <<<"$conf" || fail "nginx.conf has no session cache"
[ "$(grep -o 'ssl_session_ticket_key [^;]*' <<<"$conf" | sed 's|.*/||' | tr '\n' ' ')" = "g11-k2.key g11-k1.key g11-k3.key " ] ||
  fail "ticket keys not in the order current, previous, next: $(grep -o 'ssl_session_ticket_key [^;]*' <<<"$conf")"
grep -q 'ssl_early_data on' <<<"$conf" && fail "early data on"
grep -qF 'ssl_early_data off;' <<<"$conf" || fail "nginx.conf does not turn early data off"
keys=$(compose exec -T node sh -c 'cd /var/lib/edgeweir-node/nginx/conf/tls-tickets && stat -c "%n %a %s" *.key' | tr -d '\r' | tr '\n' ' ')
[ "$keys" = "g11-k1.key 600 80 g11-k2.key 600 80 g11-k3.key 600 80 " ] || fail "ticket key files: $keys"
[ "$(compose exec -T node stat -c %a /var/lib/edgeweir-node/session-ticket-keys.json | tr -d '\r')" = 600 ] || fail "session-ticket-keys.json mode"
for v in 2 3; do
  [ "$(sess c.g11.test /tmp/g11-s1$v out -tls1_$v)" = "New, TLSv1.$v" ] || fail "first TLS 1.$v handshake"
  [ "$(sess c.g11.test /tmp/g11-s1$v in -tls1_$v)" = "Reused, TLSv1.$v" ] || fail "TLS 1.$v session not resumed"
  # The same site's other name resumes (the client does offer it); another
  # site's name never does.
  [ "$(sess c2.g11.test /tmp/g11-s1$v in -tls1_$v)" = "Reused, TLSv1.$v" ] || fail "TLS 1.$v session not resumed for another name of the site"
  [ "$(sess a.g11.test /tmp/g11-s1$v in -tls1_$v)" = "New, TLSv1.$v" ] || fail "TLS 1.$v session of site-g11c resumed for site-g11a"
done
# A session with a verified client certificate keeps it (SUCCESS without
# presenting one again: only a resumed session can say so); one without
# stays without.
# shellcheck disable=SC2086
[ "$(sess m.g11.test /tmp/g11-m13 out -tls1_3 $CLIENT)" = "New, TLSv1.3" ] || fail "mTLS handshake"
[ "$(sess m.g11.test /tmp/g11-m13 in -tls1_3)" = "Reused, TLSv1.3" ] || fail "the mTLS session not resumed"
r=$(https_req m.g11.test m.g11.test /resumed -tls1_3 -sess_in /tmp/g11-m13)
[ "$(status_line <<<"$r")" = 200 ] && grep -qi '^X-Client-Verify: SUCCESS$' <<<"$r" || fail "a resumed mTLS session: $(status_line <<<"$r")"
[ "$(sess m.g11.test /tmp/g11-n13 out -tls1_3)" = "New, TLSv1.3" ] || fail "handshake without a client certificate"
[ "$(sess m.g11.test /tmp/g11-n13 in -tls1_3)" = "Reused, TLSv1.3" ] || fail "the session without a certificate not resumed"
r=$(https_req m.g11.test m.g11.test /resumed-none -tls1_3 -sess_in /tmp/g11-n13)
[ "$(status_line <<<"$r")" = 403 ] || fail "a resumed session without a certificate: $(status_line <<<"$r")"
early=$(compose exec -T node sh -c 'printf "GET / HTTP/1.1\r\nHost: c.g11.test\r\n\r\n" >/tmp/g11-early; (sleep 1; echo Q) | openssl s_client -connect 127.0.0.1:8443 -servername c.g11.test -tls1_3 -sess_in /tmp/g11-s13 -early_data /tmp/g11-early 2>&1' | tr -d '\r')
grep -q 'Early data was accepted' <<<"$early" && fail "early data accepted"
grep -Eq 'Early data was (rejected|not sent)' <<<"$early" || fail "no early data status: $(grep -i early <<<"$early")"
pass "G11: TLS 1.2 and 1.3 sessions resume for the site only, keep the client certificate, no early data"

# Ticket key rotation: nginx.conf names other files (a reload), the old
# current key still decrypts.
conf_before=$(conf_id)
rev=$(curl -fsS -X POST "$HELPER/g11?rotate=1")
WAIT_SECS=60 wait_for "G11 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(conf_id)" != "$conf_before" ] || fail "the ticket key rotation did not reload nginx"
keys=$(compose exec -T node sh -c 'ls /var/lib/edgeweir-node/nginx/conf/tls-tickets' | tr -d '\r' | tr '\n' ' ')
[ "$keys" = "g11-k2.key g11-k3.key g11-k4.key " ] || fail "ticket key files after the rotation: $keys"
for v in 2 3; do
  [ "$(sess c.g11.test /tmp/g11-s1$v in -tls1_$v)" = "Reused, TLSv1.$v" ] || fail "TLS 1.$v ticket of the previous key not resumed after the rotation"
done
pass "G11: ticket key rotation reloads, tickets of the previous key still resume"
rev=$(curl -fsS -X POST "$HELPER/g11?enabled=false")
WAIT_SECS=60 wait_for "base revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
[ -z "$(compose exec -T node sh -c 'ls /var/lib/edgeweir-node/nginx/conf/tls-tickets 2>/dev/null' | tr -d '\r')" ] || fail "ticket key files left without keys"
grep -qF 'ssl_session_tickets off;' <<<"$(compose exec -T node cat /var/lib/edgeweir-node/nginx/conf/nginx.conf)" || fail "tickets not off without keys"

# G12 (access-auth-v1, ADR-0038): Basic, signed URLs A-D and forward
# authentication through the origin layer, before the rules and the cache
# (g12.go). whoami echoes the request line and headers it receives.
rev=$(curl -fsS -X POST "$HELPER/g12")
WAIT_SECS=60 wait_for "G12 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
req() { # host path [curl arguments...] -> response headers and body
  local host=$1 path=$2; shift 2
  curl -s -D - -H "Host: $host" "$@" "$NODE$path" | tr -d '\r'
}
status_of() { head -1 <<<"$1" | awk '{print $2}'; }
header_of() { awk -F': ' -v n="$(tr 'A-Z' 'a-z' <<<"$2")" 'tolower($1)==n {print $2; exit}' <<<"$1"; }
md5hex() { printf %s "$1" | openssl md5 | awk '{print $NF}'; }

r=$(req basic.g12.test /g12-basic)
[ "$(status_of "$r")" = 401 ] || fail "Basic without credentials: $(status_of "$r")"
[ "$(header_of "$r" WWW-Authenticate)" = 'Basic realm="G12", charset="UTF-8"' ] || fail "Basic challenge: $(header_of "$r" WWW-Authenticate)"
[ "$(header_of "$r" X-Edgeweir-Error)" = auth-required ] || fail "Basic error code: $(header_of "$r" X-Edgeweir-Error)"
# The rules never see the identity headers a visitor sends: g12-identity
# (X-Auth-User: mallory, 403) stays quiet.
[ "$(status_of "$(req basic.g12.test /g12-basic -H 'X-Auth-User: mallory')")" = 401 ] || fail "a rule saw the visitor's X-Auth-User"
r=$(req basic.g12.test /g12-basic -u alice:g12-password -H 'X-Auth-User: mallory')
[ "$(status_of "$r")" = 200 ] || fail "Basic with credentials: $(status_of "$r")"
grep -q '^X-Auth-User: alice$' <<<"$r" || fail "the origin did not get X-Auth-User"
grep -q 'mallory' <<<"$r" && fail "the visitor's X-Auth-User reached the origin"
grep -qi '^Authorization:' <<<"$r" && fail "Authorization reached the origin"
[ "$(header_of "$(req basic.g12.test /g12-basic -u alice:g12-password)" X-Cache)" = HIT ] || fail "Basic: the second request is not a cache hit"
[ "$(status_of "$(req basic.g12.test /g12-basic)")" = 401 ] || fail "a cached object without credentials"
[ "$(status_of "$(req basic.g12.test /g12-basic -u alice:wrong-password)")" = 401 ] || fail "a wrong password"
pass "G12: Basic 401 with the challenge, 200 with credentials (removed, X-Auth-User added), cache hits still checked"

# Raw paths an origin may route elsewhere than nginx's normalized $uri
# (edgeweir.uripath): in every auth scope, never cached, never HTTP-01.
[ "$(status_of "$(req scope.g12.test /page)")" = 200 ] || fail "scope: a path outside /admin/"
[ "$(status_of "$(req scope.g12.test /admin/x)")" = 401 ] || fail "scope: /admin/x"
for p in '/admin/..%2Fx' '/admin/..%2fx' '/admin/x/..%2F..%2Fy' '/admin;p/x' '/admin/.%2E/x' '/x/../admin/y'; do
  r=$(req scope.g12.test "$p" --path-as-is)
  [ "$(status_of "$r")" = 401 ] || fail "scope: the ambiguous path $p: $(status_of "$r")"
done
[ "$(status_of "$(req scope.g12.test '/admin/..%2Fx' --path-as-is -u alice:g12-password)")" = 200 ] || fail "scope: credentials on an ambiguous path"
# nginx merges "//"; an origin that keeps the empty segment may route
# /admin//public/x under /admin/: exclusions do not apply to it.
[ "$(status_of "$(req scope.g12.test /admin/public/x)")" = 200 ] || fail "scope: the excluded /admin/public/x"
r=$(req scope.g12.test '/admin//public/x' --path-as-is)
[ "$(status_of "$r")" = 401 ] || fail "scope: an exclusion applied to /admin//public/x: $(status_of "$r")"
for i in 1 2; do
  r=$(req demo.test '/g12-amb/..%2Fpage' --path-as-is)
  [ "$(status_of "$r") $(header_of "$r" X-Cache)" = "200 BYPASS" ] || fail "an ambiguous path was cached: $(status_of "$r") $(header_of "$r" X-Cache)"
done
r=$(req ua.test '/x/..%2F.well-known/acme-challenge/origin-token_1' --path-as-is)
grep -q '^Hostname:' <<<"$r" && fail "a path normalized to an HTTP-01 token skipped Under Attack"
pass "G12: ambiguous raw paths (encoded separators, dot segments, path parameters) are in every auth scope, never cached, never HTTP-01; no exclusion for //"

now=$(date +%s)
key=g12-url-key-0123456789
sa=$(md5hex "/v/a.mp4@$now@r1@$key")
r=$(req url.g12.test "/v/a.mp4?sign=$now-r1-$sa&x=1")
[ "$(status_of "$r")" = 200 ] || fail "A: a valid signature: $(status_of "$r")"
grep -q '^GET /v/a.mp4?x=1 HTTP/1.1$' <<<"$r" || fail "A: the origin did not get the URI without the signature: $(grep '^GET' <<<"$r")"
sa2=$(md5hex "/v/a.mp4@$now@r2@$key")
[ "$(header_of "$(req url.g12.test "/v/a.mp4?x=1&sign=$now-r2-$sa2")" X-Cache)" = HIT ] || fail "A: another valid signature of the URL is not a cache hit"
old=$((now - 2200))
r=$(req url.g12.test "/v/a.mp4?sign=$old-r1-$(md5hex "/v/a.mp4@$old@r1@$key")")
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 auth-expired" ] || fail "A: an expired signature: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
r=$(req url.g12.test "/v/a.mp4?sign=$now-r1-$(md5hex "/v/a.mp4@$now@r1@another-key-000000")")
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 auth-denied" ] || fail "A: a wrong signature: $(status_of "$r")"
[ "$(status_of "$(req url.g12.test /v/a.mp4)")" = 403 ] || fail "A: no signature"
r=$(req url.g12.test "/$now/$(md5hex "/b/x.txt@$now@$key")/b/x.txt")
[ "$(status_of "$r")" = 200 ] && grep -q '^GET /b/x.txt HTTP/1.1$' <<<"$r" || fail "B: $(status_of "$r") $(grep '^GET' <<<"$r")"
r=$(req url.g12.test "/$(md5hex "/c/x.txt@$now@g12-backup-key-abcdefghij")/$now/c/x.txt")
[ "$(status_of "$r")" = 200 ] && grep -q '^GET /c/x.txt HTTP/1.1$' <<<"$r" || fail "C with the backup key: $(status_of "$r")"
r=$(req url.g12.test "/d.txt?t=$now&sign=$(md5hex "/d.txt@$now@$key")")
[ "$(status_of "$r")" = 200 ] && grep -q '^GET /d.txt HTTP/1.1$' <<<"$r" || fail "D: $(status_of "$r") $(grep '^GET' <<<"$r")"
[ "$(status_of "$(req url.g12.test "/$old/$(md5hex "/b/x.txt@$old@$key")/b/x.txt")")" = 403 ] || fail "B: an expired signature"
pass "G12: signed URLs A-D valid, expired and wrong; the signature removed before the cache and the origin"

auth_calls() { curl -fsS "$HELPER/g12/auth" | head -1; }
r=$(req fwd.g12.test /app/x -H 'Cookie: sid=bad')
[ "$(status_of "$r")" = 401 ] || fail "forward: a refused request: $(status_of "$r")"
[ "$(header_of "$r" WWW-Authenticate)" = 'Bearer realm="g12"' ] || fail "forward: the service's challenge"
[ "$(header_of "$r" X-Edgeweir-Error)" = auth-denied ] || fail "forward: error code"
grep -q '^{"error":"login required"}$' <<<"$r" || fail "forward: the service's body"
r=$(req fwd.g12.test '/app/x?q=1' -H 'Cookie: sid=good' -H 'X-Auth-User: mallory' -H 'X-Secret: no')
[ "$(status_of "$r")" = 200 ] || fail "forward: an allowed request: $(status_of "$r")"
grep -q '^X-Auth-User: alice$' <<<"$r" || fail "forward: X-Auth-User not copied to the origin"
grep -q 'mallory\|X-Auth-Other' <<<"$r" && fail "forward: headers the service did not name reached the origin"
seen=$(curl -fsS "$HELPER/g12/auth")
for want in 'X-Original-Uri: /app/x?q=1' 'X-Original-Method: GET' 'X-Original-Host: fwd.g12.test' 'Cookie: sid=good' 'X-Seen-Uri: /check' 'X-Seen-Host: console:8086' 'X-Seen-Method: GET'; do
  grep -qF "$want" <<<"$seen" || fail "forward: the service did not get '$want': $seen"
done
grep -q '^X-Real-Ip: ' <<<"$seen" && grep -q '^X-Forwarded-For: ' <<<"$seen" || fail "forward: client address headers: $seen"
grep -qi '^X-Secret\|^User-Agent\|^Accept:' <<<"$seen" && fail "forward: headers outside the list reached the service: $seen"
before=$(auth_calls)
[ "$(status_of "$(req fwd.g12.test /app/y -H 'Cookie: sid=good')")" = 200 ] || fail "forward: cached answer"
[ "$(auth_calls)" = "$before" ] || fail "forward: the answer was not cached ($before -> $(auth_calls))"
r=$(req fwd.g12.test /login/page)
[ "$(status_of "$r")" = 302 ] && [ "$(header_of "$r" Location)" = 'https://login.g12.test/?rd=/login/page' ] || fail "forward: login redirect: $(status_of "$r") $(header_of "$r" Location)"
r=$(req fwd.g12.test /down/x)
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "503 auth-unavailable" ] || fail "forward: a failing service: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
[ "$(status_of "$(req fwd.g12.test /open/x)")" = 200 ] || fail "forward: a failing service that lets requests through"
pass "G12: forward authentication allows, refuses (401 passed on), redirects, copies headers, caches answers, 503 when unavailable"
before=$(auth_calls)
r=$(req fwd1.g12.test '/app/..%2Fx' --path-as-is -H 'Cookie: sid=good')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "400 auth-path-ambiguous" ] || fail "one forward rule: an ambiguous path: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
[ "$(auth_calls)" = "$before" ] || fail "one forward rule: the service was asked about an ambiguous path"
[ "$(status_of "$(req fwd1.g12.test /app/x -H 'Cookie: sid=good')")" = 200 ] || fail "one forward rule: an allowed request"
[ "$(status_of "$(req fwd1.g12.test /other/x -H 'Cookie: sid=bad')")" = 200 ] || fail "one forward rule: a path outside its scope"
pass "G12: one forward authentication rule refuses an ambiguous path (400) without asking the service"
r=$(req tls.g12.test /app/x -H 'Cookie: sid=bad')
[ "$(status_of "$r") $(header_of "$r" WWW-Authenticate)" = '401 Bearer realm="g12"' ] || fail "HTTPS forward: a refused request: $(status_of "$r")"
r=$(req tls.g12.test /app/x -H 'Cookie: sid=good')
[ "$(status_of "$r")" = 200 ] && grep -q '^X-Auth-User: alice$' <<<"$r" || fail "HTTPS forward: an allowed request: $(status_of "$r")"
seen=$(curl -fsS "$HELPER/g12/auth")
grep -qF 'X-Seen-Tls: console' <<<"$seen" && grep -qF 'X-Seen-Host: console:8447' <<<"$seen" || fail "HTTPS forward: the service's TLS name and Host: $seen"
before=$(auth_calls)
r=$(req tls.g12.test /bad/x -H 'Cookie: sid=good')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "503 auth-unavailable" ] || fail "HTTPS forward: a certificate for another name: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
[ "$(auth_calls)" = "$before" ] || fail "HTTPS forward: the request reached a service whose certificate names another host"
pass "G12: forward authentication over HTTPS verifies the service's certificate (SNI the URL's host), 503 for another name"

leaks=$(compose logs node 2>&1 | grep -c 'g12-password\|g12-url-key\|g12-backup-key\|pbkdf2-sha256' || true)
[ "$leaks" = 0 ] || fail "the node's logs carry a G12 secret ($leaks lines)"
pass "G12: no password, hash or key in the node's logs"
rev=$(curl -fsS -X POST "$HELPER/g12?enabled=false")
WAIT_SECS=60 wait_for "base revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"

# G13 (access-control-v1, ADR-0039): the site's block and allow lists by
# the PROXY protocol's client address, CORS preflights answered at the edge
# and CORS headers on cache hits, hotlink protection (403 and 302), user
# agents, security headers on cache hits without Server, WebSocket origins
# (g13.go). req, status_of and header_of are G12's.
rev=$(curl -fsS -X POST "$HELPER/g13")
WAIT_SECS=60 wait_for "G13 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
r=$(pp_request ac.g13.test 198.51.100.130 /g13-list | tr -d '\r')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 ip-blocked" ] || fail "site block list: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
[ "$(pp_status ac.g13.test 198.51.100.131)" = 200 ] || fail "a client on the site's block and allow lists"
[ "$(pp_status ac.g13.test 198.51.100.129)" = 200 ] || fail "a client on neither list"
resp=$(curl -fsS -X POST "$HELPER/ban?site=site-g13&cidr=198.51.100.132/31")
WAIT_SECS=10 wait_for "site ban ${resp% *}" pp_banned ac.g13.test 198.51.100.133
[ "$(pp_status ac.g13.test 198.51.100.132)" = 200 ] || fail "a site ban applied to a client on the site's allow list"
curl -fsS -X POST "$HELPER/unban?id=${resp% *}" >/dev/null
pass "G13: site block list 403 ip-blocked; the site's allow list skips it and the site's bans"

r=$(req ac.g13.test /api/items -X OPTIONS -H 'Origin: https://app.g13.test' -H 'Access-Control-Request-Method: POST' \
  -H 'Access-Control-Request-Headers: content-type')
[ "$(status_of "$r")" = 204 ] || fail "CORS preflight: $(status_of "$r")"
for want in 'Access-Control-Allow-Origin: https://app.g13.test' 'Access-Control-Allow-Credentials: true' \
  'Access-Control-Allow-Methods: GET, POST' 'Access-Control-Allow-Headers: content-type' 'Access-Control-Max-Age: 600' \
  'Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers' 'Cache-Control: no-store' 'X-Content-Type-Options: nosniff'; do
  grep -qixF "$want" <<<"$r" || fail "CORS preflight without '$want': $r"
done
grep -q '^OPTIONS ' <<<"$r" && fail "the preflight reached the origin: $r"
r=$(req ac.g13.test /api/items -X OPTIONS -H 'Origin: https://evil.g13.test' -H 'Access-Control-Request-Method: POST')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 cors-origin-denied" ] || fail "CORS preflight of another origin: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
[ -z "$(header_of "$r" Access-Control-Allow-Origin)" ] || fail "Access-Control-Allow-Origin for another origin"
req ac.g13.test /api/data -H 'Origin: https://app.g13.test' >/dev/null
r=$(req ac.g13.test /api/data -H 'Origin: https://app.g13.test')
[ "$(header_of "$r" X-Cache)" = HIT ] || fail "CORS: the second request is not a cache hit"
[ "$(header_of "$r" Access-Control-Allow-Origin) $(header_of "$r" Access-Control-Allow-Credentials) $(header_of "$r" Access-Control-Expose-Headers)" = "https://app.g13.test true X-Total" ] ||
  fail "CORS headers on a cache hit: $r"
[[ "$(header_of "$r" Vary)" == *Origin* ]] || fail "Vary without Origin: $(header_of "$r" Vary)"
r=$(req ac.g13.test /api/data -H 'Origin: https://evil.g13.test')
[ "$(header_of "$r" X-Cache)" = HIT ] && [ -z "$(header_of "$r" Access-Control-Allow-Origin)" ] || fail "another origin got the cached object's CORS headers"
pass "G13: CORS preflights answered at the edge (204 with the Origin, credentials and Vary; 403 for other origins), CORS headers on cache hits"
r=$(req pto.g13.test /pre -X OPTIONS -H 'Origin: https://app.g13.test' -H 'Access-Control-Request-Method: PUT' \
  -H 'Access-Control-Request-Headers: content-type')
[ "$(status_of "$r")" = 200 ] && grep -q '^OPTIONS /pre HTTP/1.1$' <<<"$r" || fail "a preflight handed to the origin: $(status_of "$r") $r"
for want in 'Access-Control-Allow-Origin: https://app.g13.test' 'Access-Control-Allow-Credentials: true' \
  'Access-Control-Allow-Methods: GET, PUT' 'Access-Control-Allow-Headers: content-type' 'Access-Control-Max-Age: 300'; do
  grep -qixF "$want" <<<"$r" || fail "a preflight the origin answered without '$want': $r"
done
[[ "$(header_of "$r" Vary)" == *Origin*Access-Control-Request-Method*Access-Control-Request-Headers* ]] ||
  fail "a preflight the origin answered: Vary $(header_of "$r" Vary)"
pass "G13: preflights the origin answers keep its status and body and get the edge's preflight headers"

r=$(req ac.g13.test /img/a.png -H 'Referer: https://evil.g13.test/page')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 hotlink-denied" ] || fail "hotlink: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
[ "$(status_of "$(req ac.g13.test /img/a.png -H 'Referer: https://www.ac.g13.test/page')")" = 200 ] || fail "hotlink: a Referer of the site's own domain"
[ "$(status_of "$(req ac.g13.test /img/a.png)")" = 200 ] || fail "hotlink: no Referer"
[ "$(status_of "$(req ac.g13.test /img/a.css -H 'Referer: https://evil.g13.test/')")" = 200 ] || fail "hotlink: another extension"
r=$(req redir.g13.test /img/a.png -H 'Referer: https://evil.g13.test/')
loc=$(header_of "$r" Location)
[ "$(status_of "$r")" = 302 ] && [[ "$loc" == */hotlink.png ]] && [ "$(header_of "$r" Cache-Control)" = no-store ] ||
  fail "hotlink redirect: $(status_of "$r") $loc $(header_of "$r" Cache-Control)"
[ "$(status_of "$(req redir.g13.test /hotlink.png -H 'Referer: https://evil.g13.test/')")" = 200 ] || fail "hotlink: the redirect target itself"
pass "G13: hotlink 403 for other sites' pages, the site's domains and empty referers pass, 302 to the target"

r=$(req ac.g13.test /ua -A 'BadBot/1.0')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 ua-denied" ] || fail "user agent deny: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
[ "$(status_of "$(req ac.g13.test /ua -A 'Googlebot BadBot/1.0')")" = 200 ] || fail "an allowed user agent that a deny rule matches too"
pass "G13: user agents denied with 403 ua-denied, an allow rule wins"

req ac.g13.test /sec >/dev/null
r=$(req ac.g13.test /sec)
[ "$(header_of "$r" X-Cache)" = HIT ] || fail "security headers: the second request is not a cache hit"
[ "$(header_of "$r" X-Content-Type-Options) $(header_of "$r" X-Frame-Options) $(header_of "$r" Referrer-Policy)" = "nosniff DENY no-referrer" ] ||
  fail "security headers on a cache hit: $r"
grep -qi '^Server:' <<<"$r" && fail "Server header on a cache hit of ac.g13.test: $(grep -i '^Server:' <<<"$r")"
grep -qi '^Server:' <<<"$(req ac.g13.test /img/b.png -H 'Referer: https://evil.g13.test/')" && fail "Server header on an error page of ac.g13.test"
grep -qi '^Server:' <<<"$(req demo.test /g13-server)" || fail "no Server header on a site without security headers"
pass "G13: security headers on cache hits and error pages, Server hidden"

ws_req() { req ws.g13.test /ws -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "$@"; }
r=$(ws_req -H 'Origin: https://evil.g13.test')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 websocket-origin-denied" ] || fail "WebSocket from another origin: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
r=$(ws_req)
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 websocket-origin-denied" ] || fail "WebSocket without Origin: $(status_of "$r")"
r=$(curl -fsS "$HELPER/ws?host=ws.g13.test&origin=http://ws.g13.test")
[ "$r" = "ws HTTP/1.1 hello" ] || fail "WebSocket from the allowed origin: '$r'"
pass "G13: WebSocket upgrades only from the site's origins (403 websocket-origin-denied)"
rev=$(curl -fsS -X POST "$HELPER/g13?enabled=false")
WAIT_SECS=60 wait_for "base revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"

# G14 (waf-v2, rules-body-v1, challenge-v2, ADR-0040): the rule actions,
# CRS exclusions by path, request body fields, rate limit bans and the
# challenge additions (g14.go). Bans by the PROXY protocol's client address.
features=$(curl -fsS "$HELPER/features")
for f in waf-v2 rules-body-v1 challenge-v2; do grep -qx "$f" <<<"$features" || fail "$f not reported"; done
rev=$(curl -fsS -X POST "$HELPER/g14")
WAIT_SECS=60 wait_for "G14 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
r=$(pp_request waf.g14.test 198.51.100.141 /g14-ban | tr -d '\r')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 ip-banned" ] || fail "ban action: $(status_of "$r") $(header_of "$r" X-Edgeweir-Error)"
pp_banned waf.g14.test 198.51.100.141 || fail "the address the ban action banned is not banned"
[ "$(pp_status waf.g14.test 198.51.100.140)" = 200 ] || fail "the ban action banned a neighbouring address"
[ "$(pp_status demo.test 198.51.100.141)" = 200 ] || fail "the ban action's site ban reached another site"
reported() { curl -fsS "$HELPER/g14/bans" | grep -q "$1"; }
WAIT_SECS=30 wait_for "ban action reported" reported '^unspecified site-g14 198.51.100.141/32 waf_rule g14-ban '
pass "G14: ban action answers 403 ip-banned, bans the address at site scope and reports it with the rule"

r=$(req waf.g14.test /g14-respond)
[ "$(status_of "$r") $(header_of "$r" Content-Type) $(header_of "$r" Cache-Control)" = "200 application/json no-store" ] ||
  fail "respond: $(status_of "$r") $(header_of "$r" Content-Type) $(header_of "$r" Cache-Control)"
[ "$(tail -1 <<<"$r")" = '{"ok":true}' ] && [ -z "$(header_of "$r" X-Edgeweir-Error)" ] || fail "respond body: $r"
r=$(req waf.g14.test /g14-teapot)
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "418 rule-response" ] && grep -q '418' <<<"$r" || fail "respond with the error page: $(status_of "$r")"
code=0; curl -s -o /dev/null -H 'Host: waf.g14.test' "$NODE/g14-close" || code=$?
[ "$code" = 52 ] || fail "close: curl exit $code, want 52 (empty reply)"
pass "G14: respond with a static body and with the error page of 418, close without a response"

SQLI='id=1%27%20OR%20%271%27%3D%271'
[ "$(crs waf.g14.test "$NODE/g14-other?$SQLI")" = "403 - waf-blocked" ] || fail "CRS on waf.g14.test: $(crs waf.g14.test "$NODE/g14-other?$SQLI")"
[ "$(crs waf.g14.test "$NODE/g14-skipcrs?$SQLI")" = "200 MISS -" ] || fail "skip crs: $(crs waf.g14.test "$NODE/g14-skipcrs?$SQLI")"
[ "$(crs waf.g14.test "$NODE/g14-detect?$SQLI")" = "200 MISS -" ] || fail "config crs detect: $(crs waf.g14.test "$NODE/g14-detect?$SQLI")"
pass "G14: a skip action keeps one path out of the CRS, a config rule's detect mode lets it log, another path is still blocked"
[ "$(crs waf.g14.test "$NODE/g14-excluded/x?$SQLI")" = "200 MISS -" ] || fail "exclusion by path: $(crs waf.g14.test "$NODE/g14-excluded/x?$SQLI")"
# Dot segments make the raw path ambiguous (edgeweir.uripath): no exclusion
# applies even where the normalized path is under one.
[ "$(crs waf.g14.test --path-as-is "$NODE/g14-other/../g14-excluded/y?$SQLI")" = "403 - waf-blocked" ] ||
  fail "an exclusion applied to an ambiguous path: $(crs waf.g14.test --path-as-is "$NODE/g14-other/../g14-excluded/y?$SQLI")"
[ "$(crs waf.g14.test --path-as-is "$NODE/g14-excluded/../g14-other?$SQLI")" = "403 - waf-blocked" ] ||
  fail "an exclusion reached another path through ..: $(crs waf.g14.test --path-as-is "$NODE/g14-excluded/../g14-other?$SQLI")"
# Nor to a raw path with "//", which nginx merges and the origin may not.
[ "$(crs waf.g14.test --path-as-is "$NODE/g14-excluded//y?$SQLI")" = "403 - waf-blocked" ] ||
  fail "an exclusion applied to a raw path with //: $(crs waf.g14.test --path-as-is "$NODE/g14-excluded//y?$SQLI")"
[ "$(crs waf.g14.test "$NODE/g14-target?$SQLI")" = "200 MISS -" ] || fail "exclusion of a target: $(crs waf.g14.test "$NODE/g14-target?$SQLI")"
[ "$(crs waf.g14.test "$NODE/g14-target?q=1%27%20OR%20%271%27%3D%271")" = "403 - waf-blocked" ] || fail "exclusion of a target: another argument"
[ "$(crs waf.g14.test "$NODE/g14-target/x?$SQLI")" = "403 - waf-blocked" ] || fail "an exact exclusion matched a longer path"
r=$(req waf.g14.test "/g14-excluded/echo-$RANDOM")
grep -q 'from g14$' <<<"$r" && ! grep -qi '^header x-edgeweir-waf' <<<"$r" || fail "X-Edgeweir-Waf(-Ex) reached the origin: $r"
pass "G14: CRS exclusions by path prefix (normalized; none for ambiguous raw paths or //) and by exact path for one argument"

json() { # file [path] -> status; body in g14.b, headers in g14.h
  curl -s -o "$TMPDIR_E2E/g14.b" -D "$TMPDIR_E2E/g14.h" -w '%{http_code}' -H 'Host: waf.g14.test' -H 'Content-Type: application/json' \
    --data-binary "@$1" "$NODE${2:-/g14-api}"
}
sha256hex() { openssl dgst -sha256 <"$1" | awk '{print $NF}'; }
denied_by_rule() { tr -d '\r' <"$TMPDIR_E2E/g14.h" | grep -qix 'x-edgeweir-error: policy-denied'; }
printf '{"cmd":["rm -rf /"]}' >"$TMPDIR_E2E/rm.json"
printf '{"cmd":["ls"]}' >"$TMPDIR_E2E/ls.json"
pad=$(head -c 40000 /dev/zero | tr '\0' x)
printf '{"pad":"%s","cmd":["rm -rf /"]}' "$pad" >"$TMPDIR_E2E/rm-big.json"
printf '{"pad":"%s","cmd":["ls"]}' "$pad" >"$TMPDIR_E2E/ls-big.json"
[ "$(json "$TMPDIR_E2E/rm.json")" = 403 ] && denied_by_rule || fail "a JSON body field: $(cat "$TMPDIR_E2E/g14.b")"
[ "$(json "$TMPDIR_E2E/ls.json")" = 200 ] && [ "$(cat "$TMPDIR_E2E/g14.b")" = "body 14 $(sha256hex "$TMPDIR_E2E/ls.json")" ] ||
  fail "a body the rules read must reach the origin as it was: $(cat "$TMPDIR_E2E/g14.b")"
[ "$(json "$TMPDIR_E2E/rm-big.json")" = 403 ] && denied_by_rule || fail "a JSON body field of a 40 KB body (nginx's temporary file)"
[ "$(json "$TMPDIR_E2E/ls-big.json")" = 200 ] && [ "$(cat "$TMPDIR_E2E/g14.b")" = "body $(wc -c <"$TMPDIR_E2E/ls-big.json" | tr -d ' ') $(sha256hex "$TMPDIR_E2E/ls-big.json")" ] ||
  fail "a 40 KB body after the rules and the CRS: $(cat "$TMPDIR_E2E/g14.b")"
# A form body (a content type the CRS allows) over and within the limit.
upload() { curl -s -o "$TMPDIR_E2E/g14.b" -w '%{http_code}' -H 'Host: waf.g14.test' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary "@$1" "$NODE/g14-upload"; }
{ printf 'a='; head -c 70000 /dev/zero | tr '\0' a; } >"$TMPDIR_E2E/big.form"
[ "$(upload "$TMPDIR_E2E/big.form")" = 422 ] && [ "$(cat "$TMPDIR_E2E/g14.b")" = truncated ] || fail "a body over the limit is not truncated: $(cat "$TMPDIR_E2E/g14.b")"
printf 'a=small' >"$TMPDIR_E2E/small.form"
[ "$(upload "$TMPDIR_E2E/small.form")" = 200 ] && [ "$(cat "$TMPDIR_E2E/g14.b")" = "body 7 $(sha256hex "$TMPDIR_E2E/small.form")" ] ||
  fail "a body within the limit counted as truncated: $(cat "$TMPDIR_E2E/g14.b")"
pass "G14: a JSON body field blocks (in memory and from the temporary file), bodies reach the origin, over the limit truncated"

for i in 1 2; do pp_request waf.g14.test 198.51.100.146 "/g14-rl/$i" >/dev/null; done
r=$(pp_request waf.g14.test 198.51.100.146 /g14-rl/3 | tr -d '\r')
[ "$(status_of "$r")" = 429 ] || fail "rate limit: $(status_of "$r")"
pp_banned waf.g14.test 198.51.100.146 || fail "the address over the rate limit is not banned"
WAIT_SECS=30 wait_for "rate limit ban reported" reported '^unspecified site-g14 198.51.100.146/32 rate_limit g14-rl 3/2$'
pass "G14: a rate limit with a ban answers 429 over the limit, then bans the address and reports the count"

req waf.g14.test "/g14-log/x" >/dev/null
logged() { curl -fsS "$HELPER/g14/logs" | grep -q "$1"; }
WAIT_SECS=30 wait_for "access log line of the log rule" logged '^site-g14 200 /g14-log/x 10000 g14-log$'
curl -fsS "$HELPER/g14/logs" | grep -q '^site-g14 [0-9]* /g14-respond ' && fail "a line without a log rule on a site without sampling"
pass "G14: a log rule writes the access log line whatever the sample rate, with its id"

r=$(req ch.g14.test /page -H 'Accept-Language: en')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Challenge)" = "403 js" ] || fail "Under Attack on ch.g14.test: $(status_of "$r")"
grep -q '<title>G14 check</title>' <<<"$r" && grep -q '<h1>G14 check</h1><p class="hint">One moment &lt;please&gt;</p>' <<<"$r" ||
  fail "challenge page without the site's English texts"
grep -q '<h1>G14 检查</h1><p class="hint">请稍候</p>' <<<"$(req ch.g14.test /page -H 'Accept-Language: zh-CN')" || fail "challenge page without the site's Chinese texts"
r=$(pp_request ch.g14.test 198.51.100.144 /page 'User-Agent: Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' | tr -d '\r')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Challenge)" = "403 js" ] || fail "a crawler claim DNS does not back skipped the challenge: $(status_of "$r")"
pass "G14: challenge pages with the site's title and hint per language; an unverified crawler claim is challenged"

pp_post() { # host client path body
  exec 3<>"/dev/tcp/127.0.0.1/${E2E_PP_PORT:-28081}"
  printf 'PROXY TCP4 %s 10.0.0.1 40000 8081\r\nPOST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$2" "$3" "$1" "${#4}" "$4" >&3
  cat <&3
  exec 3<&-
}
for i in 1 2 3; do
  r=$(pp_post ch.g14.test 198.51.100.143 /.edgeweir/challenge/verify "t=forged-$i&a=0&r=/" | tr -d '\r')
  [ "$(status_of "$r")" = 303 ] || fail "a failed answer: $(status_of "$r")"
done
[ "$(pp_status ch.g14.test 198.51.100.143)" = 403 ] && ! pp_banned ch.g14.test 198.51.100.143 || fail "banned before the threshold"
for i in 1 2 3; do
  t=$(pp_request ch.g14.test 198.51.100.143 /page | token_of)
  [ -n "$t" ] || fail "missing JS challenge before failure $i"
  pp_post ch.g14.test 198.51.100.143 /.edgeweir/challenge/verify "t=$t&a=00&r=/" >/dev/null
done
pp_banned ch.g14.test 198.51.100.143 || fail "three failed answers did not ban the address"
WAIT_SECS=30 wait_for "challenge failure ban reported" reported '^unspecified site-g14c 198.51.100.143/32 challenge_failures - 3/3$'
pass "G14: three failed challenge answers ban the address at site scope"
rev=$(curl -fsS -X POST "$HELPER/g14?enabled=false")
WAIT_SECS=60 wait_for "base revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"

# G16 (access-logs-v2, stats-dims-v1, ADR-0041): the access log fields and
# a site's optional fields, a blocked request logged on a site that samples
# nothing, the live view (edgeweir-node accesslog) and the statistics
# dimensions (g16.go). GeoIP comes from the synthetic database
# (203.0.113.0/24: NZ, AS64512) for the PROXY protocol's client address.
features=$(curl -fsS "$HELPER/features")
for f in access-logs-v2 stats-dims-v1 origin-stats-v1; do grep -qx "$f" <<<"$features" || fail "$f not reported"; done
rev=$(curl -fsS -X POST "$HELPER/g16")
WAIT_SECS=60 wait_for "G16 revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
g16_get() { # host client path [header line...]
  local host=$1 client=$2 path=$3 extra="" h
  shift 3
  for h in "$@"; do extra+="$h"$'\r\n'; done
  exec 3<>"/dev/tcp/127.0.0.1/${E2E_PP_PORT:-28081}"
  printf 'PROXY TCP4 %s 10.0.0.1 40000 8081\r\nGET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n' "$client" "$path" "$host" "$extra" >&3
  cat <&3
  exec 3<&-
}
FIREFOX='Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0'
# The live view first: the data plane records only while someone watches.
compose exec -T node timeout 8 edgeweir-node accesslog --json --site site-g16 >"$TMPDIR_E2E/g16-live.jsonl" 2>"$TMPDIR_E2E/g16-live.err" &
live=$!
sleep 2
r=$(g16_get log.g16.test 203.0.113.161 "/g16-a?x=1&y=two" "User-Agent: $FIREFOX" \
  "Referer: https://ref.g16.test/page?token=secret#frag" "X-Trace-Id: e2e-trace" | tr -d '\r')
[ "$(status_of "$r")" = 200 ] || fail "log.g16.test: $(status_of "$r")"
r=$(g16_get blk.g16.test 203.0.113.162 /g16-block "User-Agent: curl/8.0" | tr -d '\r')
[ "$(status_of "$r") $(header_of "$r" X-Edgeweir-Error)" = "403 policy-denied" ] || fail "blk.g16.test: $(status_of "$r")"
[ "$(status_of "$(g16_get blk.g16.test 203.0.113.162 /g16-open | tr -d '\r')")" = 200 ] || fail "blk.g16.test /g16-open"
off=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: off.g16.test' "$NODE/g16-off")
[ "$off" = 502 ] || fail "off.g16.test: $off, want 502"
for i in 1 2 3; do curl -s -o /dev/null -H 'Host: log.g16.test' "$NODE/g16-live-$i"; done
curl -s -o /dev/null -H 'Host: demo.test' "$NODE/g16-other-site"
live_has() { grep -q "\"path\":\"$1\"" "$TMPDIR_E2E/g16-live.jsonl"; }
WAIT_SECS=10 wait_for "live requests" live_has /g16-live-3
wait "$live" || true
grep '"path":"/g16-a"' "$TMPDIR_E2E/g16-live.jsonl" | grep '"country":"NZ"' | grep '"site_id":"site-g16"' | grep -q '"http_version":"1.1"' ||
  fail "live view without the request's fields: $(cat "$TMPDIR_E2E/g16-live.jsonl")"
! grep -q '"query"\|g16-other-site\|g16-block' "$TMPDIR_E2E/g16-live.jsonl" || fail "live view: optional fields or other sites: $(cat "$TMPDIR_E2E/g16-live.jsonl")"
pass "G16: edgeweir-node accesslog --json prints the site's requests live, with their fields"

g16_logged() { curl -fsS "$HELPER/g16/logs" | grep -Eq "$1"; }
WAIT_SECS=30 wait_for "access log line with the new fields" g16_logged \
  '^site-g16 200 /g16-a rate=10000 ua=Mozilla/5\.0_\(X11;_Linux_x86_64;_rv:131\.0\)_Gecko/20100101_Firefox/131\.0 referer=https://ref\.g16\.test/page http=1\.1 scheme=http tls=- country=NZ asn=64512 as=Synthetic_AS64512 upstream=200 upstream_addr=[0-9.]+:80 ms=[0-9]+ bytes=[1-9][0-9]* type=text/plain reason=- rule=- query=x=1&y=two headers=x-trace-id:e2e-trace peer=[0-9a-f.:]+$'
pass "G16: lines carry UA, Referer without its query, HTTP version, country, network, origin, media type, query, header and peer"
WAIT_SECS=30 wait_for "the blocked request's line" g16_logged \
  '^site-g16b 403 /g16-block rate=10000 ua=curl/8\.0 .* country=NZ asn=64512 .* upstream=0 upstream_addr=- .* reason=rule rule=g16-block query=- headers=- peer=-$'
g16_logged '^site-g16b 200 /g16-open ' && fail "a line for an unblocked request on a site that samples nothing"
pass "G16: a blocked request on a site that samples nothing is logged with its reason and rule"

# Minutes are uploaded once complete (the agent drains every 60 s).
g16_dims() {
  local s
  s=$(curl -fsS "$HELPER/g16/stats")
  for want in '^site-g16 country NZ ' '^site-g16 asn 64512_Synthetic_AS64512 ' '^site-g16 referer ref\.g16\.test ' \
    '^site-g16 browser firefox ' '^site-g16 os linux ' '^site-g16 device desktop ' '^site-g16 http 1\.1 ' '^site-g16 tls none ' \
    '^site-g16b reason rule ' '^site-g16b browser tool ' \
    '^site-g16 origin o1 [1-9][0-9]* cf=0 to=0 tls=0 inv=0 e5=0 answered=[1-9]' '^site-g16c origin o1 [1-9][0-9]* cf=[1-9][0-9]* .* answered=0 ms=0$'; do
    grep -Eq "$want" <<<"$s" || return 1
  done
}
WAIT_SECS=180 wait_for "statistics dimensions uploaded" g16_dims
pass "G16: countries, networks, referring hosts, user agent classes, versions, block reasons and each origin's fetches in the uploaded minutes"
rev=$(curl -fsS -X POST "$HELPER/g16?enabled=false")
WAIT_SECS=60 wait_for "base revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"

# G18 (image-convert-v1, ADR-0043): WebP / AVIF variants of cached images.
# img.test converts JPEG and PNG to both formats, webp.test JPEG to WebP.
grep -qx image-convert-v1 <<<"$(curl -fsS "$HELPER/features")" || fail "feature image-convert-v1 not reported"
img() { # host path [accept] [method] -> "<x-cache> <content-type> <vary|->", the body in $TMPDIR_E2E/img
  local method=()
  case "${4:-}" in "") ;; HEAD) method=(--head) ;; *) method=(-X "$4") ;; esac
  curl -s -o "$TMPDIR_E2E/img" -D "$TMPDIR_E2E/img.h" "${method[@]}" -H "Host: $1" ${3:+-H "Accept: $3"} "$NODE$2" >/dev/null
  tr -d '\r' <"$TMPDIR_E2E/img.h" | awk -F': ' '
    tolower($1)=="x-cache" {c=$2} tolower($1)=="content-type" {t=$2}
    tolower($1)=="vary" {n=split(tolower($2), v, / *, */); for (i=1; i<=n; i++) if (v[i]=="accept") a="vary"}
    END {print c, t, (a ? a : "-")}'
}
magic() { od -An -tx1 -N12 "$TMPDIR_E2E/img" | tr -d ' \n'; }
WEBP='image/webp,*/*'
AVIF='image/avif,image/webp,image/apng,image/*,*/*;q=0.8'
NAV='text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8'
[ "$(img img.test /pics/photo.jpg "$WEBP")" = "MISS image/webp vary" ] || fail "Accept: image/webp is not converted to WebP: $(img img.test /pics/photo.jpg "$WEBP")"
[ "$(img img.test /pics/photo.jpg "$WEBP")" = "HIT image/webp vary" ] || fail "the WebP variant is not a HIT the second time"
case "$(magic)" in 52494646????????57454250) ;; *) fail "the WebP variant is not a WebP file: $(magic)" ;; esac
webp_size=$(wc -c <"$TMPDIR_E2E/img" | tr -d " ")
grep -qi '^x-edgeweir-image' "$TMPDIR_E2E/img.h" && fail "the converter's headers reach the client"
[ "$(img img.test /pics/photo.jpg "$AVIF")" = "MISS image/avif vary" ] || fail "Accept: image/avif is not converted to AVIF"
[ "$(img img.test /pics/photo.jpg "$AVIF")" = "HIT image/avif vary" ] || fail "the AVIF variant is not a HIT the second time"
case "$(magic)" in ????????6674797061766966) ;; *) fail "the AVIF variant is not an AVIF file: $(magic)" ;; esac
[ "$(img img.test /pics/photo.jpg '*/*')" = "MISS image/jpeg vary" ] || fail "*/* does not get the original"
[ "$(img img.test /pics/photo.jpg)" = "HIT image/jpeg vary" ] || fail "no Accept does not share the original's key"
case "$(magic)" in ffd8ff*) ;; *) fail "the original is not the JPEG: $(magic)" ;; esac
[ "$(img img.test /pics/photo.jpg "$NAV")" = "HIT image/jpeg vary" ] || fail "a navigation does not get the original"
[ "$(curl -fsS -H 'Host: img.test' "$NODE/pics/count")" = 3 ] || fail "the origin served /pics/photo.jpg $(curl -fsS -H 'Host: img.test' "$NODE/pics/count") times, not once per class"
pass "G18: Accept picks AVIF, WebP or the original (navigations the original), each cached once and HIT, Vary: Accept"
[ "$(img img.test /pics/photo.jpg "$WEBP" HEAD)" = "HIT image/webp vary" ] || fail "HEAD of the WebP variant"
grep -qi "^content-length: $webp_size" "$TMPDIR_E2E/img.h" || fail "HEAD of the WebP variant does not tell its length"
curl -s -o "$TMPDIR_E2E/img" -H 'Host: img.test' -H "Accept: $WEBP" -H 'Range: bytes=0-11' "$NODE/pics/photo.jpg"
case "$(magic)" in 52494646????????57454250) ;; *) fail "a range of the WebP variant is not its first bytes: $(magic)" ;; esac
[ "$(img img.test /pics/photo "$WEBP")" = "MISS image/webp vary" ] || fail "a path without an extension is not converted"
[ "$(img webp.test /pics/photo.jpg "$AVIF")" = "MISS image/webp vary" ] || fail "a WebP-only site answers AVIF clients with WebP"
[ "$(img img.test /pics/icon.png "$WEBP")" = "MISS image/webp vary" ] || fail "the PNG is not converted"
[ "$(img webp.test /pics/icon.png "$WEBP")" = "MISS image/png -" ] || fail "a site that does not convert PNG varies PNG paths"
[ "$(img img.test /pics/app.js "$WEBP")" = "MISS text/javascript -" ] || fail "a script path varies by Accept"
pass "G18: HEAD and ranges of a variant, paths without an extension, WebP-only sites, PNG, other paths untouched"
[ "$(img img.test /pics/huge.jpg "$WEBP")" = "MISS image/jpeg vary" ] || fail "an image over the pixel limit is converted"
[ "$(img img.test /pics/huge.jpg "$WEBP")" = "HIT image/jpeg vary" ] || fail "the original kept for the WebP class is not cached"
[ "$(img img.test /pics/tiny.jpg "$WEBP")" = "MISS image/jpeg vary" ] || fail "an image under the size limit is converted"
# (The log is read completely first: with pipefail an early grep -q would
# fail the pipeline.)
compose logs --no-color node >"$TMPDIR_E2E/node.log" 2>&1
grep -q 'msg="image converted"' "$TMPDIR_E2E/node.log" || fail "the agent logged no conversion"
pass "G18: over the pixel limit and under the size limit the original is served and cached"
task=$(curl -fsS -X POST "$HELPER/purge-prefix?site=site-img&host=img.test&path=/pics/")
wait_for "purge task $task" sh -c "curl -fsS $HELPER/task-results | grep -q '^$task TASK_STATE_SUCCEEDED'"
[ "$(img img.test /pics/photo.jpg "$WEBP")" = "MISS image/webp vary" ] || fail "a prefix purge left the WebP variant"
[ "$(img img.test /pics/photo.jpg "$AVIF")" = "MISS image/avif vary" ] || fail "a prefix purge left the AVIF variant"
pass "G18: purges clear every variant of a URL"
WAIT_SECS=180 wait_for "saved bytes uploaded" sh -c "[ \"\$(curl -fsS $HELPER/g18/saved)\" -gt 0 ]"
pass "G18: saved bytes reach the console ($(curl -fsS "$HELPER/g18/saved") bytes)"

# Markdown for Agents (markdown-v1): md.test converts every path but
# /md/private/ and caches everything; mdlive.test caches nothing.
grep -qx markdown-v1 <<<"$(curl -fsS "$HELPER/features")" || fail "feature markdown-v1 not reported"
md() { # host path [accept] [method] -> "<x-cache|-> <content-type> <vary|->", the body in $TMPDIR_E2E/md
  # HEAD as --head: with -X HEAD curl waits for the body Content-Length announces.
  local method=()
  case "${4:-}" in "") ;; HEAD) method=(--head) ;; *) method=(-X "$4") ;; esac
  curl -s -o "$TMPDIR_E2E/md" -D "$TMPDIR_E2E/md.h" "${method[@]}" -H "Host: $1" ${3:+-H "Accept: $3"} "$NODE$2" >/dev/null
  tr -d '\r' <"$TMPDIR_E2E/md.h" | awk -F': ' '
    tolower($1)=="x-cache" {c=$2} tolower($1)=="content-type" {t=$2}
    tolower($1)=="vary" {n=split(tolower($2), v, / *, */); for (i=1; i<=n; i++) if (v[i]=="accept") a="vary"}
    END {print (c ? c : "-"), t, (a ? a : "-")}'
}
mdh() { tr -d '\r' <"$TMPDIR_E2E/md.h" | awk -F': ' -v k="$1" 'tolower($1)==k {print $2}'; }
AGENT='text/markdown, text/html;q=0.9, */*;q=0.8'
BROWSER='text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
MDTYPE='text/markdown; charset=utf-8'
got=$(md md.test /md/page "$BROWSER")
[ "$got" = "MISS text/html; charset=utf-8 vary" ] || fail "a browser does not get the HTML: $got"
grep -q '<h1>Converted page</h1>' "$TMPDIR_E2E/md" || fail "the HTML body changed"
got=$(md md.test /md/page "$AGENT")
[ "$got" = "MISS $MDTYPE vary" ] || fail "Accept: text/markdown does not get Markdown: $got"
head -1 "$TMPDIR_E2E/md" | grep -qx -- '---' || fail "the Markdown has no frontmatter"
grep -qx 'description: Markdown for Agents end to end' "$TMPDIR_E2E/md" || fail "frontmatter description missing"
grep -qx '# Converted page' "$TMPDIR_E2E/md" || fail "the heading is not Markdown"
grep -qF 'Read the [next page](http://md.test/md/next).' "$TMPDIR_E2E/md" || fail "links are not absolute"
grep -qF '| Key | Value |' "$TMPDIR_E2E/md" || fail "the table is not Markdown"
grep -qF '{"@type":"WebPage","name":"E2E"}' "$TMPDIR_E2E/md" || fail "the JSON-LD block is missing"
grep -qE 'Home|Footer text|tracking' "$TMPDIR_E2E/md" && fail "navigation, footer or scripts survived"
[ "$(mdh x-markdown-tokens)" -gt 0 ] 2>/dev/null || fail "no x-markdown-tokens"
[ "$(mdh content-signal)" = "ai-train=yes, search=yes, ai-input=yes" ] || fail "no default content-signal"
[ -z "$(mdh etag)" ] || fail "the Markdown keeps the HTML's ETag"
grep -qi '^x-edgeweir-' "$TMPDIR_E2E/md.h" && fail "the converter's headers reach the client"
md_size=$(wc -c <"$TMPDIR_E2E/md" | tr -d " ")
[ "$(md md.test /md/page "$AGENT")" = "HIT $MDTYPE vary" ] || fail "the Markdown variant is not a HIT the second time"
[ "$(md md.test /md/page "$BROWSER")" = "HIT text/html; charset=utf-8 vary" ] || fail "the HTML is not a HIT after the Markdown"
[ "$(md md.test /md/page)" = "HIT text/html; charset=utf-8 vary" ] || fail "no Accept does not share the HTML's key"
[ "$(curl -fsS -H 'Host: md.test' "$NODE/md/count")" = 2 ] || fail "the origin served /md/page $(curl -fsS -H 'Host: md.test' "$NODE/md/count") times, not once per variant"
pass "Markdown: the same URL is HTML for browsers and Markdown for agents, each cached once and HIT, Vary: Accept"
[ "$(md md.test /md/page "$AGENT" HEAD)" = "HIT $MDTYPE vary" ] || fail "HEAD of the Markdown variant"
[ "$(mdh content-length)" = "$md_size" ] || fail "HEAD of the Markdown does not tell its length"
[ "$(md md.test /md/gz "$AGENT")" = "MISS $MDTYPE vary" ] || fail "gzip-encoded HTML is not converted"
[ -z "$(mdh content-encoding)" ] || fail "the converted gzip page keeps Content-Encoding"
[ "$(md md.test /md/data.json "$AGENT")" = "MISS application/json -" ] || fail "a JSON path is handled as Markdown"
[ "$(md md.test /md/private/page "$AGENT")" = "MISS text/html; charset=utf-8 -" ] || fail "an excluded path is converted"
own=$(md md.test /md/own "$AGENT")
[ "$own" = "MISS text/markdown vary" ] || fail "the origin's own Markdown does not pass: $own"
grep -qx "# Origin's own Markdown" "$TMPDIR_E2E/md" || fail "the origin's own Markdown changed"
[ "$(md mdlive.test /md/page "$AGENT" | cut -d' ' -f2-)" = "$MDTYPE vary" ] || fail "an uncached site is not converted"
[ "$(md mdlive.test /md/page "$AGENT" | cut -d' ' -f1)" != HIT ] || fail "an uncached site cached the Markdown"
# The content type has a space ("text/plain; charset=utf-8"): the last field is the vary.
got=$(md mdlive.test /other "$AGENT")
[ "${got##* }" = - ] && [ "${got#*text/markdown}" = "$got" ] || fail "a path outside the include prefixes is converted: $got"
pass "Markdown: HEAD, gzip origins, other types, excluded paths, the origin's own Markdown, uncached sites and include prefixes"
task=$(curl -fsS -X POST "$HELPER/purge-prefix?site=site-md&host=md.test&path=/md/")
wait_for "purge task $task" sh -c "curl -fsS $HELPER/task-results | grep -q '^$task TASK_STATE_SUCCEEDED'"
[ "$(md md.test /md/page "$AGENT")" = "MISS $MDTYPE vary" ] || fail "a prefix purge left the Markdown variant"
[ "$(md md.test /md/page "$BROWSER")" = "MISS text/html; charset=utf-8 vary" ] || fail "a prefix purge left the HTML"
task=$(curl -fsS -X POST "$HELPER/purge-tag?site=site-md&tag=mdpage")
wait_for "purge task $task" sh -c "curl -fsS $HELPER/task-results | grep -q '^$task TASK_STATE_SUCCEEDED'"
[ "$(md md.test /md/page "$AGENT")" = "MISS $MDTYPE vary" ] || fail "a tag purge left the Markdown variant"
[ "$(md md.test /md/page "$BROWSER")" = "MISS text/html; charset=utf-8 vary" ] || fail "a tag purge left the HTML"
pass "Markdown: prefix and tag purges clear both variants"
WAIT_SECS=180 wait_for "Markdown responses uploaded" sh -c "[ \"\$(curl -fsS $HELPER/md/responses)\" -gt 0 ]"
pass "Markdown: converted responses reach the console ($(curl -fsS "$HELPER/md/responses"))"

# Signed node packages use the same mTLS download, apply and rollback path.
ext_publish() { curl -fsS -X POST "$HELPER/extensions?mode=$1"; }
ext_http() { client -sS --max-time 10 "$@"; }
ext_closed() {
  local port connects
  for port in ${1:-19145 19146}; do
    connects=$(ext_http -o /dev/null -w '%{num_connects}' "http://node:$port/" 2>/dev/null) || true
    [ "$connects" = 0 ] || return 1
  done
}
ext_ready_log() { compose logs node | grep -q 'node extension initialized token=zero node=node-e2e'; }
ext_hot() { ext_http http://node:19145/ | grep -q '"token":"two"' && ext_http http://node:19145/ | grep -q '"secret":true'; }
ext_head() {
  compose exec -T node perl -MIO::Socket::INET -e '
    my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $ARGV[1], Timeout => 10) or die $!;
    print $s "HEAD $ARGV[0] HTTP/1.0\r\nHost: demo.test\r\n\r\n";
    local $/; my $r = <$s>; $r =~ m{^HTTP/\S+ (\d+)}; my $code = $1;
    $r =~ s/^.*?\r\n\r\n//s; print "$code " . length($r);' "$1" "${2:-19145}"
}
rev=$(ext_publish unbound)
wait_for "unbound node package" applied_is "$rev APPLY_STATE_APPLIED"
ext_closed || fail "manifest default_port opened an unbound listener"
rev=$(ext_publish zero)
wait_for "zero-site node configuration" applied_is "$rev APPLY_STATE_APPLIED"
# Observe init before any listener request, with no site capable of invoking it.
wait_for "node init in a worker timer" ext_ready_log
r=$(ext_http --path-as-is 'http://node:19145/a%62?query=hidden')
grep -Eq '"path":"(\\/|/)ab"' <<<"$r" || fail "listen did not receive ngx.var.uri: $r"
grep -q '"inited":true' <<<"$r" || fail "zero-site node init did not run: $r"
for port in 19145 19146; do
  [ "$(ext_http -o /dev/null -w '%{http_code}' -X PUT "http://node:$port/")" = 405 ] || fail "unsigned method reached listener $port"
done
small=$(printf '%4096s' '' | tr ' ' x)
large="${small}x"
[ "$(ext_http -o /dev/null -w '%{http_code}' --data-binary "$small" http://node:19145/)" = 200 ] || fail "default body limit rejected 4096 bytes"
[ "$(ext_http -o /dev/null -w '%{http_code}' --data-binary "$large" http://node:19145/)" = 413 ] || fail "default body limit accepted 4097 bytes"
for port in 19145 19146; do
  [ "$(ext_http -o /dev/null -w '%{http_code}' -H 'Transfer-Encoding: chunked' -H 'Content-Length:' --data-binary "$large" "http://node:$port/")" = 413 ] || fail "chunked body exceeded signed limit at $port"
done
[ "$(ext_http -o /dev/null -w '%{http_code}' --data-binary '' http://node:19146/)" = 200 ] || fail "signed zero rejected an empty body"
[ "$(ext_http -o /dev/null -w '%{http_code}' --data-binary x http://node:19146/)" = 413 ] || fail "signed zero accepted a byte"
[ "$(ext_http -o /dev/null -w '%{http_code}' -H 'Transfer-Encoding: chunked' -H 'Content-Length:' --data-binary x http://node:19146/)" = 413 ] || fail "signed zero accepted an unsized byte"
[ "$(ext_head /)" = '200 0' ] || fail "HEAD listener sent a body"
[ "$(ext_head /fail)" = '503 0' ] || fail "failed HEAD listener sent a body or fell through"
[ "$(ext_http -o /dev/null -w '%{http_code}' -H 'Host: demo.test' http://node:19145/fail)" = 503 ] || fail "listener failure fell through to the site"
pass "node listener: zero-site timer init, normalized URI, signed methods, finite default/zero/chunked body limits and HEAD"

rev=$(ext_publish enabled)
wait_for "node listener with existing sites" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(status_code demo.test)" = 200 ] || fail "node package disrupted an existing site"
ext_http http://node:19145/ | grep -Eq '"logs":[1-9][0-9]*' || fail "node log did not run on a site with no extension association"
reloads_before=$(reloads)
rev=$(ext_publish hot)
wait_for "node global settings" applied_is "$rev APPLY_STATE_APPLIED"
wait_for "node timer sees global config and secret rotation" ext_hot
[ "$(reloads)" = "$reloads_before" ] || fail "global settings or secret rotation reloaded nginx"
rev=$(ext_publish deny)
wait_for "node listener ACL" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(ext_http -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 192.0.2.1' -H 'Forwarded: for=192.0.2.1' http://node:19145/)" = 403 ] || fail "forwarded headers bypassed the TCP peer ACL"
rev=$(ext_publish loopback)
wait_for "loopback-only node binding" applied_is "$rev APPLY_STATE_APPLIED"
ext_closed 19147 || fail "loopback binding accepted a LAN peer"
loopback=$(compose exec -T node perl -MIO::Socket::INET -e '
  my $s=IO::Socket::INET->new(PeerAddr=>"127.0.0.1",PeerPort=>19147,Timeout=>10) or die $!;
  print $s "GET / HTTP/1.0\r\nHost: local\r\n\r\n"; print scalar <$s>;')
grep -q ' 200 ' <<<"$loopback" || fail "loopback peer could not use its binding"
for mode in disabled kill; do
  rev=$(ext_publish "$mode")
  wait_for "node listener $mode" applied_is "$rev APPLY_STATE_APPLIED"
  ext_closed || fail "$mode left a listener bound"
  rev=$(ext_publish enabled)
  wait_for "node listener restored" applied_is "$rev APPLY_STATE_APPLIED"
  [ "$(ext_http -o /dev/null -w '%{http_code}' http://node:19145/)" = 200 ] || fail "enable did not restore the binding"
done
# A foreign TCP owner must fail before installation, leaving old site and listener traffic.
compose exec -d -T node perl -MIO::Socket::INET -e '
  my $s=IO::Socket::INET->new(LocalAddr=>"0.0.0.0",LocalPort=>19148,Listen=>1) or die $!;
  open my $f, ">", "/tmp/ext-listener-external.pid" or die $!; print $f "$$\n"; close $f; sleep 300;'
wait_for "foreign TCP owner" compose exec -T node test -s /tmp/ext-listener-external.pid
for mode in conflict badbind; do
  old=$rev
  ext_publish "$mode" >/dev/null
  wait_for "node binding preflight failure" applied_is "$old APPLY_STATE_FAILED"
  [ "$(ext_http -o /dev/null -w '%{http_code}' http://node:19145/)" = 200 ] || fail "preflight failure removed the old listener"
  [ "$(status_code demo.test)" = 200 ] || fail "preflight failure disrupted site traffic"
done
compose exec -T node perl -e 'open my $f,"<","/tmp/ext-listener-external.pid" or die $!; my $pid=<$f>; kill "TERM",$pid; unlink "/tmp/ext-listener-external.pid";'
rev=$(ext_publish unknown)
wait_for "undeclared binding rejected" applied_is "$rev APPLY_STATE_APPLIED"
ext_closed || fail "an undeclared binding opened a listener"
curl -fsS "$HELPER/extensions/status" | grep -q 'node-status failed' || fail "undeclared binding failure was not reported"
rev=$(ext_publish enabled)
wait_for "node binding rollback" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(ext_http -o /dev/null -w '%{http_code}' http://node:19145/)" = 200 ] || fail "rollback did not restore the listener"
curl -fsS "$HELPER/extensions/status" | grep -q '"state":"listening"' || fail "confirmed listener was not reported"
pass "node listener: LAN/loopback and TCP ACL, hot globals/secrets, disable/restore, preflight preservation, undeclared binding and rollback"

node_address=$(ext_http -o /dev/null -w '%{remote_ip}' http://node/)
rev=$(ext_publish 'reload&bind=127.0.0.1')
wait_for "controlled loopback listener before reload failure" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(ext_head / 19149)" = '200 0' ] || fail "controlled loopback listener is unavailable"
conf_before=$(conf_id)
file_before=$(compose exec -T node sha256sum /var/lib/edgeweir-node/nginx/conf/nginx.conf)
compose exec -d -T node perl -MIO::Socket::INET -e '
  my $s=IO::Socket::INET->new(LocalAddr=>$ARGV[0],LocalPort=>19149,Listen=>1) or die $!;
  open my $f, ">", "/tmp/ext-listener-reload-foreign.pid" or die $!; print $f "$$\n"; close $f; sleep 300;' "$node_address"
wait_for "foreign owner on another address of the controlled port" compose exec -T node test -s /tmp/ext-listener-reload-foreign.pid
old=$rev
rejected=$(ext_publish "reload&bind=$node_address")
wait_for "unconfirmed nginx reload rejected" applied_is "$old APPLY_STATE_FAILED"
[ "$rejected" != "$old" ] || fail "reload fixture did not publish a new revision"
compose logs node | grep -F "bind() to $node_address:19149 failed" >/dev/null || fail "nginx did not encounter the real foreign socket"
compose logs node | grep -F 'nginx did not load the new configuration' >/dev/null || fail "waitForConf did not reject the failed reload"
[ "$(conf_id)" = "$conf_before" ] || fail "failed reload changed the live worker ConfID"
[ "$(compose exec -T node sha256sum /var/lib/edgeweir-node/nginx/conf/nginx.conf)" = "$file_before" ] || fail "failed reload did not restore the previous configuration file"
[ "$(ext_head / 19149)" = '200 0' ] || fail "failed reload removed the previous listener"
[ "$(status_code demo.test)" = 200 ] || fail "failed reload disrupted previous site traffic"
compose exec -T node perl -e 'open my $f,"<","/tmp/ext-listener-reload-foreign.pid" or die $!; my $pid=<$f>; kill "TERM",$pid; unlink "/tmp/ext-listener-reload-foreign.pid";'
rev=$(ext_publish "reload&bind=$node_address")
wait_for "same binding succeeds after the foreign socket is released" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(ext_http -o /dev/null -w '%{http_code}' http://node:19149/)" = 200 ] || fail "released binding did not become reachable"
[ "$(conf_id)" != "$conf_before" ] || fail "successful binding change kept the old ConfID"
rev=$(ext_publish enabled)
wait_for "normal node bindings restored after reload failure test" applied_is "$rev APPLY_STATE_APPLIED"
ext_closed 19149 || fail "the previous address binding remained open after restoration"
pass "node listener: real nginx bind failure rejects the revision, preserves traffic and restores the file; releasing the foreign socket permits the same binding"

rev=$(ext_publish zero)
wait_for "zero-site LKG to restore" applied_is "$rev APPLY_STATE_APPLIED"
compose pause console >/dev/null
compose restart node >/dev/null
wait_for "cached node listener restored from offline LKG" ext_head /
[ "$(ext_http -o /dev/null -w '%{http_code}' http://node:19145/)" = 503 ] || fail "offline listener with no secret did not fail closed"
[ "$(status_code demo.test)" = 404 ] || fail "zero-site offline LKG changed its site set"
control GET /v1/extensions | grep -q '"node-status"' || fail "offline LKG did not verify and load the cached node package"
compose unpause console >/dev/null
rev=$(ext_publish mixed)
wait_for "site and node packages" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(status_code ext-closed.test)" = 200 ] || fail "signed site fixture did not load"
read -r node_digest site_digest <<<"$(curl -fsS "$HELPER/extensions/digests")"
compose pause console >/dev/null
compose exec -T node rm "/var/lib/edgeweir-node/extensions/$node_digest.ewx" "/var/lib/edgeweir-node/extensions/$site_digest.ewx"
compose restart node >/dev/null
wait_for "site traffic from LKG with missing packages" sh -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: demo.test' $NODE/)\" = 200 ]"
ext_closed || fail "an unverified node package restored a binding"
[ "$(status_code ext-closed.test)" = 503 ] || fail "missing closed site package silently became fail-open"
compose unpause console >/dev/null
old=$rev
ext_publish transient >/dev/null
wait_for "online transient package error rejects apply" applied_is "$old APPLY_STATE_FAILED"
[ "$(status_code demo.test)" = 200 ] || fail "transient package fetch disrupted old site traffic"
rev=$(ext_publish mixed)
wait_for "signed packages recovered through normal download" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(status_code ext-closed.test)" = 200 ] || fail "site package did not recover"
[ "$(ext_http -o /dev/null -w '%{http_code}' http://node:19145/)" = 200 ] || fail "node listener did not recover"
pass "LKG extensions: verified cache restores bindings; missing archives preserve closed site refs, reject node bindings, and online failures keep the old revision"

EARLY_HINTS_REUSE=1 bash ./early-hints.sh

reloads_before=$(compose logs node | grep -c "nginx configuration installed and reloaded" || true)
rev=$(curl -fsS -X POST "$HELPER/publish")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(status_code demo2.test)" = 200 ] || fail "demo2.test not served after adding its partition"
reloads_after=$(compose logs node | grep -c "nginx configuration installed and reloaded" || true)
[ "$reloads_after" -eq "$((reloads_before + 1))" ] || fail "new site must add one structural reload ($reloads_before -> $reloads_after)"
pass "revision $rev added a dedicated site partition"

reloads_before=$reloads_after
rev=$(curl -fsS -X POST "$HELPER/update")
wait_for "revision $rev applied" applied_is "$rev APPLY_STATE_APPLIED"
[ "$(status_code alias.demo2.test)" = 200 ] || fail "existing-site alias not served after hot update"
reloads_after=$(compose logs node | grep -c "nginx configuration installed and reloaded" || true)
[ "$reloads_before" = "$reloads_after" ] || fail "existing-site change reloaded nginx ($reloads_before -> $reloads_after)"
pass "revision $rev hot-updated without nginx reload"

compose restart node >/dev/null
wait_for "node back after restart" sh -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: demo2.test' $NODE/)\" = 200 ]"
compose logs node | grep "serving last-known-good configuration" >/dev/null || fail "LKG not restored on restart"
compose exec -T node edgeweir-node security | grep -q '"current": "e2e-key-2"' || fail "challenge keys not restored on restart"
pass "last-known-good configuration served after restart"

if [ "${E2E_STATS:-0}" = "1" ]; then
  # Buckets are uploaded once their minute is complete (agent drains every 60s).
  WAIT_SECS=180 wait_for "stats uploaded" sh -c "[ \"\$(curl -fsS $HELPER/stats | cut -d' ' -f1)\" != 0 ]"
  pass "per-minute stats uploaded ($(curl -fsS "$HELPER/stats"))"
  # The restart emptied the data plane's counters: match CRS rules again.
  [ "$(crs crs-block.test "$NODE/search?q=%3Cscript%3Ealert(4)%3C%2Fscript%3E")" = "403 - waf-blocked" ] || fail "CRS not active after the restart"
  WAIT_SECS=180 wait_for "CRS rule counts uploaded" sh -c "curl -fsS $HELPER/waf-rules | grep -q '^site-crs-block 949110 '"
  pass "CRS rules counted per minute ($(curl -fsS "$HELPER/waf-rules" | tr '\n' ';'))"
  # Layer 4 after the restart: a refused and an accepted connection.
  [ "$(l4 tcp port=9103 pp=198.51.100.66 send=x)" = closed ] || fail "block list after the restart"
  [ "$(l4 tcp port=9100 send=counted)" = counted ] || fail "TCP 9100 after the restart"
  l4_counted() { curl -fsS "$HELPER/l4-stats" | awk '$1=="l4-echo" && $2>0 && $5>0 && $6>0 {e=1} $1=="l4-relay" && $3>0 {r=1} END {exit !(e && r)}'; }
  WAIT_SECS=180 wait_for "layer-4 statistics uploaded" l4_counted
  pass "layer-4 statistics per minute ($(curl -fsS "$HELPER/l4-stats" | tr '\n' ';'))"
fi

echo "e2e smoke test passed"
