package agent

import (
	"github.com/marvinli001/edgeweir-node/internal/configir"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"testing"
	"time"
)

func TestPathLeaseAndBudget(t *testing.T) {
	a := &Agent{plan: &configir.Plan{Tier: &configir.Tier{Port: 8444, LatencyTargets: []configir.TierLatencyTarget{{Host: "origin.test", Port: 80}}}}}
	now := time.Now()
	var leases []*nodev1.TierLatencyTarget
	for _, id := range []string{"a", "b", "c", "d"} {
		leases = append(leases, &nodev1.TierLatencyTarget{Id: id, Host: "192.0.2.1", UpperNodeId: id, Port: 8444, PlanVersion: "p"})
	}
	leases = append(leases, &nodev1.TierLatencyTarget{Id: "origin", Host: "origin.test", Port: 80, PlanVersion: "p"}, &nodev1.TierLatencyTarget{Id: "foreign", Host: "other.test", Port: 80, PlanVersion: "p"})
	a.setPathProbes(leases, now)
	p := &a.tierPaths
	if len(p.targets) != 4 || p.targets[3].id != "origin" {
		t.Fatalf("targets: %+v", p.targets)
	}
	target := p.targets[0]
	p.results[target] = pathWindow(target, nil, 4, 20, now)
	if len(p.report(now)) != 1 || len(p.report(now.Add(91*time.Second))) != 0 {
		t.Fatal("lease expiry")
	}
	leases[0].PlanVersion = "replacement"
	a.setPathProbes(leases, now.Add(time.Second))
	if len(p.report(now)) != 0 {
		t.Fatal("stale report after topology change")
	}
}
func TestPathStatistics(t *testing.T) {
	var result *nodev1.TierLatency
	now := time.Now()
	for _, ms := range []uint32{20, 22, 0, 18, 16} {
		result = pathWindow(pathTarget{}, result, 4, ms, now)
		now = now.Add(30 * time.Second)
	}
	if result.Attempts != 5 || result.Successes != 4 || result.LatencyP50Ms != 19 || result.JitterMs != 2 || result.FailureRatio != 0.2 {
		t.Fatal(result)
	}
	if r := pathWindow(pathTarget{}, result, 6, 17, now); r.Attempts != 1 {
		t.Fatal("mixed address families")
	}
	if r := pathWindow(pathTarget{}, result, 4, 0, now.Add(5*time.Minute)); r.Ok || r.Successes != 0 || r.FailureRatio != 1 {
		t.Fatal("expired successes or false RTT")
	}
}
