#!/bin/bash
# Run from the Node repo. PW_MODULE points at Playwright's index.mjs.
set -euo pipefail
here=$PWD/test/e2e/puzzle
export PUZZLE_ROOT
PUZZLE_ROOT=$(mktemp -d)
name=ew-puzzle-${PUZZLE_ROOT##*.}
containers=()
cleanup() {
  for id in "${containers[@]}"; do docker rm -f "$id" >/dev/null 2>&1 || :; done
  if [[ -n ${network:-} ]]; then docker network rm "$network" >/dev/null; fi
  if [[ -n ${agent:-} ]]; then kill "$agent" 2>/dev/null || :; wait "$agent" || :; fi
  rm -rf "$PUZZLE_ROOT"
}
trap cleanup EXIT
chmod 755 "$PUZZLE_ROOT"
# Instrument only this disposable test binary. Keep the random targets out of
# the HTTP response and release sources, including when running without JS.
python3 - "$PUZZLE_ROOT" <<'PY'
from pathlib import Path
import json, sys
root = Path(sys.argv[1])
src = Path("internal/agent/puzzle.go").resolve()
test = Path("test/e2e/puzzle/agent.go.txt").resolve()
s = src.read_text().replace('import (','import (\n "os"\n "github.com/marvinli001/edgeweir-node/internal/fsutil"')
i = s.rindex('return puzzleResponse{')
s = s[:i]+'''raw,_:=json.Marshal(solution.Target)
if err:=fsutil.WriteFileAtomic(os.Getenv("PUZZLE_ROOT")+"/"+sealed,raw,0600);err!=nil{panic(err)}
'''+s[i:]
(root/'instrumented.go').write_text(s)
(root/'overlay.json').write_text(json.dumps({"Replace":{str(src):str(root/'instrumented.go'),str(src.with_name('browser_test.go')):str(test)}}))
PY
go test -overlay="$PUZZLE_ROOT/overlay.json" -c -o "$PUZZLE_ROOT/test" ./internal/agent
"$PUZZLE_ROOT/test" -test.run '^TestPuzzleBrowser$' -test.v &
agent=$!
for i in {1..100}; do [[ -S "$PUZZLE_ROOT/b.sock" ]] && break; kill -0 "$agent"; sleep .1; done
[[ -S "$PUZZLE_ROOT/b.sock" ]]
network=$(docker network create --label "edgeweir.run=$name" "$name")
for n in a b; do
  sed "s/NODE/$n/g" "$here/nginx.conf" > "$PUZZLE_ROOT/$n.conf"
  containers+=("$(docker run -d --name "$name-$n" --network "$network" --label "edgeweir.run=$name" --memory=128m --cpus=0.5 -p 127.0.0.1::8080 \
    -v "$PWD/lua:/lua:ro" -v "$PUZZLE_ROOT:/fixture:ro" \
    "${OPENRESTY_FAT:-$(awk '/^OPENRESTY_FAT /{print $3}' Makefile)}" \
    openresty -c "/fixture/$n.conf" -g 'daemon off;')")
  docker port "$name-$n" 8080/tcp > "$PUZZLE_ROOT/$n.addr"
done
node "$here/browser.mjs" "$name" || { docker logs --tail 12 "$name-a"; docker logs --tail 12 "$name-b"; exit 1; }
