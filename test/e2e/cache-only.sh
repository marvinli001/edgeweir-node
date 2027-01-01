#!/usr/bin/env bash
# Run against a build of packaging/openresty. No network beyond loopback.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
dir=$(mktemp -d)
trap 'if [[ -s "$dir/nginx.pid" ]]; then kill "$(cat "$dir/nginx.pid")"; fi; rm -rf "$dir"' EXIT
trap 'echo "failed at line $LINENO"; tail -12 "$dir/logs/error.log"' ERR
mkdir "$dir/logs"
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key" -out "$dir/crt"
cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
pid nginx.pid;
events {}
http {
  access_log off;
  lua_package_path "${NODE_LUA:-$root/lua}/?.lua;;";
  proxy_cache_path $dir/cache keys_zone=local:1m;
  proxy_cache_path $dir/upper keys_zone=upper:1m;
  server {
    listen unix:$dir/sidecar-origin.sock;
    set \$edgeweir_site "";
    set \$edgeweir_origin_layer "";
    location / {
      access_by_lua_block {
        local ext = require("edgeweir.ext")
        local store = require("edgeweir.store")
        store.lookup_host = function(host)
          if host == "localhost" then
            return {id="site",_ext={{id="sample"}},_guards={{header="Example-Load-Tags",member="read-local-v1"}}}
          end
        end
        store.config = function() return {extensions={by_id={sample={enabled=true,sha256="abc"}}}} end
        ext.EXT.sample = {id="sample",tripped=0,sha256="abc",caps={sidecar=true},mod={}}
        ext.origin_access("sample")
      }
      proxy_pass http://127.0.0.1:38941;
    }
  }
  server {
    listen 127.0.0.1:38941;
    access_log $dir/origin;
    location / {
      default_type text/html;
      add_header Cache-Control "public, max-age=2, stale-while-revalidate=60";
      return 200 "document";
    }
  }
  server {
    listen 127.0.0.1:38943;
    access_log $dir/tier;
    location / {
      proxy_cache upper;
      proxy_pass http://127.0.0.1:38941;
    }
  }
  server {
    listen 127.0.0.1:38942;
    listen 127.0.0.1:38944 ssl;
    server_name localhost;
    http2 on;
    ssl_certificate $dir/crt;
    ssl_certificate_key $dir/key;
    set \$edgeweir_site "";
    set \$edgeweir_local "0";
    set \$edgeweir_tier_in "";
    location @retry {
      proxy_pass http://127.0.0.1:38943;
      header_filter_by_lua_block { require("edgeweir.cacheonly").finish() }
    }
    location / {
      access_by_lua_block {
        local c=require("edgeweir.cacheonly")
        local ext=require("edgeweir.ext")
        local marker={id="read-local",header="Example-Load-Tags",member="read-local-v1",
          ready=ngx.var.uri~="/disabled",generation=string.rep("a",32)}
        local site={id="site",cache_key={query="all"},extensions={
          {id="_cache_only",config={records={marker}}},{id=marker.id,config={}}}}
        local settings={node={id="node"}, by_id={[marker.id]={enabled=true,sha256="abc"}}}
        require("edgeweir.store").config=function() return {extensions=settings} end
        ext.EXT[marker.id]={id=marker.id,sha256="abc",lua_api=2,hooks={},tripped=0,
          caps={cache_only=true},manifest={cache_only=marker},mod={cache_check=function() return true end}}
        if ngx.var.uri=="/sidecar" then ext.EXT[marker.id].caps.sidecar=true end
        if ngx.var.uri=="/removed" then site.extensions[2]=nil end
        ext.prepare(site)
        if not c.start(site,ngx.req.get_headers(0),false,false) then return c.refuse() end
        if ngx.ctx.guard_id then
          if ngx.var.uri=="/retry" then return ngx.exec("@retry") end
          ngx.ctx.guard_lookup=true
        elseif ngx.var.uri=="/hint" then
          assert(require("edgeweir.earlyhints").send({"</style.css>; rel=preload; as=style"}))
        end
      }
      proxy_cache local;
      proxy_cache_lock on;
      proxy_cache_background_update on;
      proxy_cache_revalidate on;
      proxy_pass http://127.0.0.1:38943;
      header_filter_by_lua_block {
        if ngx.ctx.guard_id then
          ngx.ctx.guard_public=ngx.var.http_x_old_generation==nil
          require("edgeweir.cacheonly").finish()
        end
      }
    }
  }
}
EOF
"${NGINX_BIN:-openresty}" -p "$dir/" -c nginx.conf
check() {
  local status=$1 path=$2
  shift 2
  [[ $(curl -sS --noproxy '*' --http2 --cacert "$dir/crt" --resolve localhost:38944:127.0.0.1 \
    -D "$dir/h" -o "$dir/b" -w "%{http_code}" "$@" "https://localhost:38944/$path") == "$status" ]]
  if [[ $status = 503 ]]; then grep -iq 'cache-control: no-store' "$dir/h"; test ! -s "$dir/b"
  else grep -qx document "$dir/b"; fi
}
tag='Example-Load-Tags: null, "read-local-v1"'
check 503 cold -H "$tag"
test -z "$(find "$dir/cache" "$dir/upper" -type f -print -quit)"
for path in disabled removed sidecar retry; do check 503 "$path" -H "$tag"; done
check 503 cold -H "$tag" -H "Cookie: a=b"
check 503 cold -H "$tag" -X POST
check 503 '.edgeweir/cache-check/0123456789abcdef0123456789abcdef' -H "$tag"
grep -qi '^x-cache-proof: ' "$dir/h"
test ! -s "$dir/origin"
test ! -s "$dir/tier"
check 200 hot
check 200 hot -H "$tag"
find "$dir/cache" "$dir/upper" -type f -exec sha256sum {} + | sort >"$dir/files"
check 503 hot -H "$tag" -H "X-Old-Generation: 1"
sleep 3
check 503 hot -H "$tag"
sleep 2
find "$dir/cache" "$dir/upper" -type f -exec sha256sum {} + | sort | cmp - "$dir/files"
test "$(wc -l < "$dir/origin")" -eq 1
test "$(wc -l < "$dir/tier")" -eq 1
check 200 cold
check 200 other -H 'Example-Load-Tags: "read-local-v10"'
test "$(wc -l < "$dir/origin")" -eq 3
test "$(wc -l < "$dir/tier")" -eq 3
echo "PASS cold=503 hot=200 expired=503 guarded origin delta=0 tier delta=0 ordinary=3"
check 200 hint
grep -q '^HTTP/2 103' "$dir/h"
grep -qi '^link: </style.css>' "$dir/h"
echo "PASS proof, disabled, removed, sidecar, internal redirect, old generation and HTTP/2 103"
callback() {
  local expected=$1 site=$2 host=$3
  shift 3
  [[ $(curl -sS --unix-socket "$dir/sidecar-origin.sock" -H "X-Edgeweir-Ext-Site: $site" \
    "$@" -o "$dir/b" -w "%{http_code}" "http://$host/callback") == "$expected" ]]
}
before=$(wc -l < "$dir/origin")
callback 403 other localhost
callback 403 site moved.invalid
callback 503 site localhost -H "$tag"
callback 200 site localhost
test "$(wc -l < "$dir/origin")" -eq $((before+1))
echo "PASS origin socket enforces current host and site, denies protected requests"
