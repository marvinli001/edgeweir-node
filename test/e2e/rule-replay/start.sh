#!/usr/bin/env bash
set -euo pipefail
cd /tmp
mkdir -p state/config logs
cp /node/current.binpb state/config/
cp -r /node/lua .
cp /fixture/observe.lua lua/edgeweir/init.lua
touch trace origin.log
cat >origin.conf <<'EOF'
pid /tmp/origin.pid;
events {}
http {
  access_log /tmp/origin.log;
  server {
    listen 127.0.0.1:38803;
    location / { return 200 "origin-ok"; }
  }
}
EOF
openresty -p /tmp/ -c origin.conf -e stderr
exec /node/agent run --manage-nginx --nginx-bin "$(command -v openresty)" \
  --worker-processes 1 --state-dir /tmp/state --cache-dir /tmp/cache --lua-dir /tmp/lua \
  --control-socket /tmp/control.sock --origin-socket /tmp/origin.sock --diag-socket /tmp/diag.sock \
  --resolver 127.0.0.1 --no-extensions --image-workers 0 --markdown-workers 0 \
  --kernel-bans off --modsecurity-module off --geoip-ipinfo off
