#!/usr/bin/env bash
set -uo pipefail

# Run on InstaBox, from the node checkout, under /data/locks/check.lock.
work=/var/tmp/edgeweir-node-lowmem-20261225-tier
mkdir -p "$work/tmp"
export TMPDIR="$work/tmp"
export GOCACHE="${GOCACHE:-/var/tmp/edgeweir-node-lowmem-20261225-reload/cache}"
export GOMAXPROCS=2 GOTOOLCHAIN=go1.27.2
cleanup_tier_checks() {
    rm -r "$work"
}
trap cleanup_tier_checks EXIT

gofmt -w internal/agent/tier.go internal/agent/tier_internal_test.go \
    internal/agent/tier_activation_test.go internal/render/tier_test.go \
    cmd/edgeweir-node/main.go cmd/edgeweir-node/runtime.go cmd/edgeweir-node/runtime_test.go
go test -p 1 -count=1 ./internal/configir ./internal/render ./internal/agent \
    ./internal/upgrade ./cmd/edgeweir-node 2>&1 | tee tier-unit.log
unit=${PIPESTATUS[0]}
go test -race -p 1 -count=1 -run 'TestTier|TestGoMemoryBudget|TestRuntimeRequirements' \
    ./internal/agent ./internal/configir ./internal/render ./cmd/edgeweir-node 2>&1 | tee tier-race.log
race=${PIPESTATUS[0]}
native=0
for repeat in 1 2 3; do
    python3 internal/render/testdata/tier_runtime.py --rounds 300 2>&1 | tee "tier-runtime-$repeat.log"
    result=${PIPESTATUS[0]}
    native=$((native | result))
done
printf 'unit=%s race=%s runtime=%s\n' "$unit" "$race" "$native" | tee tier-summary.log
exit $((unit | race | native))
