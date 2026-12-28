#!/usr/bin/env bash
# Exercise nginx's actual upstream_status and bytes_sent after a 599 redirect.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
dir=$(mktemp -d)
cleanup() {
  if [[ -s "$dir/nginx.pid" ]]; then kill "$(cat "$dir/nginx.pid")"; fi
  if [[ $1 != 0 ]]; then tail -20 "$dir/logs/error.log"; fi
  rm -rf "$dir"
}
trap 'cleanup $?' EXIT
mkdir "$dir/logs"
cat > "$dir/nginx.conf" <<EOFCONF
worker_processes 1;
pid nginx.pid;
events {}
http {
  access_log off;
  lua_package_path "${NODE_LUA:-$root/lua}/?.lua;;";
  upstream sidecar {
    server unix:$dir/sidecar.sock max_fails=0;
    server unix:$dir/backup.sock backup;
  }
  server {
    listen unix:$dir/backup.sock;
    location / { return 599; }
  }
  server {
    listen unix:$dir/origin.sock;
    access_log $dir/origin;
    location / { return 200 "origin"; }
  }
  server {
    listen unix:$dir/sidecar.sock;
    location = /fetch { internal; proxy_pass http://unix:$dir/origin.sock; }
    location = /decline { return 599; }
    location = /error { return 500; }
    location = /redirect { add_header X-Accel-Redirect "/bypass"; return 200 "ok"; }
    location / {
      content_by_lua_block {
        ngx.req.read_body()
        assert(ngx.location.capture("/fetch", { method = ngx.HTTP_POST }).status == 200)
        if ngx.var.uri == "/stream" then
          ngx.header.content_length = 100
          ngx.print("partial")
          ngx.flush(true)
          ngx.sleep(0.05)
        end
        return ngx.exit(ngx.ERROR)
      }
    }
  }
  server {
    listen unix:$dir/edge.sock;
    location / {
      proxy_pass http://sidecar;
      proxy_http_version 1.1;
      proxy_set_header Connection close;
      proxy_buffering off;
      proxy_next_upstream error timeout;
      proxy_next_upstream_tries 2;
      proxy_ignore_headers X-Accel-Redirect;
      proxy_intercept_errors on;
      error_page 599 = @resume;
    }
    location @resume {
      access_by_lua_block {
        local ok = require("edgeweir.router").sidecar_can_resume(ngx.req.get_method(),
          ngx.var.upstream_status, ngx.var.upstream_bytes_sent, ngx.headers_sent)
        if not ok then return ngx.exit(502) end
      }
      proxy_pass http://unix:$dir/origin.sock;
    }
    location = /bypass { proxy_pass http://unix:$dir/origin.sock; }
  }
}
EOFCONF
"${NGINX_BIN:-openresty}" -p "$dir/" -c nginx.conf
check() {
  local method=$1 path=$2 want=$3 delta=$4 before status code=0
  before=$(wc -l < "$dir/origin")
  status=$(curl -s --max-time 5 --unix-socket "$dir/edge.sock" -X "$method" -o "$dir/b" -w '%{http_code}' "http://localhost/$path") || code=$?
  echo "$method /$path status=$status curl=$code origin_delta=$(($(wc -l < "$dir/origin")-before))"
  [[ $status = "$want" && $(wc -l < "$dir/origin") -eq $((before+delta)) ]]
  if [[ $path = stream ]]; then [[ $code = 18 && $(cat "$dir/b") = partial ]]; else [[ $code = 0 ]]; fi
}
check GET decline 200 1
check POST decline 502 0
check GET error 500 0
check GET redirect 200 0
check POST drop 502 1
check GET drop 502 1
check GET stream 200 1
rm "$dir/sidecar.sock"
check GET unavailable 200 1
