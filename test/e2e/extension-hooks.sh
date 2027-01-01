#!/usr/bin/env bash
# Run in a private network namespace with curl built for HTTP/2 and HTTP/3.
set -euo pipefail
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
mkdir -p "$dir/logs" "$dir/p/lua"
cleanup() {
  if [[ -s "$dir/nginx.pid" ]]; then kill "$(cat "$dir/nginx.pid")"; fi
  if [[ "$1" -ne 0 ]]; then tail -18 "$dir/logs/error.log"; fi
  rm -rf "$dir"
}
trap 'cleanup $?' EXIT
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key" -out "$dir/crt"
cat > "$dir/p/manifest.json" <<'EOF'
{"format":"edgeweir-node-extension-v1","id":"fixture","name":{"en":"Hints fixture"},"version":"1.0.0","publisher":"example.org","requires":{"lua_api":2},"hooks":["access_late","header_filter","log"],"capabilities":["early_hints"],"counters":["sent","unsupported","skipped","filtered","logged"]}
EOF
cat > "$dir/p/lua/main.lua" <<'EOF'
return {access_late=function(ew)
 if ew.site_id == "other" then ew.count("skipped"); return end
 if ew.req.method()~="GET" or ew.req.header("authorization") or ew.req.header("accept")~="text/html" then ew.count("skipped"); return end
 local sent=ew.early_hints({"</early.css>; rel=preload; as=style"})
 ew.count(sent and "sent" or "unsupported")
end,header_filter=function(ew)
 for _,name in ipairs({"cache-control","authorization","accept","cookie","range","user-agent"}) do ew.req.header(name) end
 ew.count("filtered")
end,log=function(ew) ew.count("logged") end}
EOF
cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
pid nginx.pid;
events {}
http {
 access_log off;
 lua_package_path "${NODE_LUA:-$PWD/lua}/?.lua;;";
 lua_shared_dict edgeweir_stats 1m;
 lua_shared_dict edgeweir_topstats 1m;
 lua_shared_dict edgeweir_meta 1m;
 lua_shared_dict edgeweir_logs 1m;
 lua_shared_dict edgeweir_tap 1m;
 init_by_lua_block { require("edgeweir.ext").init({{id="fixture",dir="$dir/p",sha256=string.rep("a",64)}}) }
 init_worker_by_lua_block {
  require("edgeweir.ext").init_worker()
  require("edgeweir.store").config=function() return {extensions={by_id={fixture={enabled=true,sha256=string.rep("a",64),config={}}}}} end
 }
 server {
  listen 127.0.0.1:38945 ssl;
  listen 127.0.0.1:38945 quic;
  http2 on;
  ssl_certificate $dir/crt;
  ssl_certificate_key $dir/key;
  set \$edgeweir_site sample;
  set \$edgeweir_local 0;
  set \$edgeweir_tier_in 0;
  location = /timing { content_by_lua_block { ngx.say(require("cjson").encode(require("edgeweir.ext").status().fixture)) } }
  location = /drain { content_by_lua_block { ngx.say(require("cjson").encode(require("edgeweir.stats").drain(ngx.time()+121))) } }
  location / {
   access_by_lua_block {
    if ngx.var.host=="other.test" then ngx.var.edgeweir_site="other" end
    local site={id=ngx.var.edgeweir_site,_ext={{id="fixture",config={}}}}
    ngx.ctx.edgeweir_site=site
    require("edgeweir.ext").access_late(site)
   }
   header_filter_by_lua_block { require("edgeweir.ext").header_filter(ngx.ctx.edgeweir_site) }
   content_by_lua_block { ngx.sleep(0.025); ngx.say("finished") }
   log_by_lua_block { require("edgeweir.stats").log() }
  }
 }
}
EOF
tree=${1:?OpenResty package root}
export LUA_PATH="$tree/lualib/?.lua;$tree/lualib/?/init.lua;;" LUA_CPATH="$tree/lualib/?.so;;" LD_LIBRARY_PATH="$tree/lib:$tree/luajit/lib"
"$tree/nginx/sbin/nginx" -p "$dir/" -c nginx.conf
curlopts=(--cacert "$dir/crt" --noproxy '*' --resolve localhost:38945:127.0.0.1 --max-time 6 -sS)
fetch() {
 local hints=$1
 shift
 curl "${curlopts[@]}" -D "$dir/headers" -o /dev/null -w 'http=%{http_version} status=%{http_code} first=%{time_starttransfer} total=%{time_total}\n' "$@" https://localhost:38945/
 grep -iE '^HTTP|^link:' "$dir/headers"
 local count=$(grep -icE '^HTTP/[0-9.]+ 103' "$dir/headers" || true)
 test "$hints" = "$count"
}
for round in {1..20}; do
fetch 1 --http2 -H 'Accept: text/html'
fetch 1 --http3-only -H 'Accept: text/html'
fetch 0 --http2 -H 'Host: other.test' -H 'Accept: text/html'
done
fetch 0 --http1.1 -H 'Accept: text/html'
fetch 0 --http2 -H 'Accept: text/html' -I
fetch 0 --http2 -H 'Accept: application/json'
fetch 0 --http2 -H 'Accept: text/html' -H 'Authorization: fixture'
curl "${curlopts[@]}" --http2 https://localhost:38945/drain | tee "$dir/counts"
jq -e '
 def counter(site; key): map(select(.site_id == site) | (.ext_counters["ext.fixture."+key] // 0)) | add;
 counter("sample";"sent")==40 and counter("sample";"unsupported")==1 and counter("sample";"skipped")==3 and
 counter("other";"sent")==0 and counter("other";"skipped")==20 and
 counter("sample";"filtered")==44 and counter("sample";"logged")==44 and
 counter("other";"filtered")==20 and counter("other";"logged")==20 and
 counter("sample";"faults")==0 and counter("other";"faults")==0
' "$dir/counts"
curl "${curlopts[@]}" --http2 https://localhost:38945/timing | tee "$dir/timing"
jq -e '.access_late_calls == 64 and .access_late_wall_us > 0 and .access_late_worker_cpu_us > 0' "$dir/timing"
if grep -E 'over its budget|\[error\]' "$dir/logs/error.log"; then exit 1; fi
