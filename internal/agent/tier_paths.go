package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const pathFeature = "tier-path-v1"

type pathEndpoint struct {
	host string
	port uint32
	peer bool
}
type pathTarget struct {
	pathEndpoint
	id, upper, version string
}
type pathProbes struct {
	mu      sync.Mutex
	until   time.Time
	targets []pathTarget
	results map[pathTarget]*nodev1.TierLatency
}

func (a *Agent) setPathProbes(in []*nodev1.TierLatencyTarget, now time.Time) {
	a.mu.Lock()
	self := a.nodeID
	var tier *configir.Tier
	if a.plan != nil {
		tier = a.plan.Tier
	}
	a.mu.Unlock()
	p := &a.tierPaths
	p.mu.Lock()
	defer p.mu.Unlock()
	var targets []pathTarget
	next := make(map[pathTarget]*nodev1.TierLatency)
	if tier != nil {
		origins := map[pathEndpoint]bool{}
		for _, o := range tier.LatencyTargets {
			origins[pathEndpoint{o.Host, o.Port, false}] = true
		}
		seen := map[string]bool{}
		peers := 0
		for _, v := range in[:min(64, len(in))] {
			if v.GetId() == "" || seen[v.GetId()] || len(v.GetId()) > 64 || v.GetPlanVersion() == "" || len(v.GetPlanVersion()) > 64 {
				continue
			}
			e := pathEndpoint{v.Host, v.Port, v.UpperNodeId != ""}
			if e.peer {
				ip, err := netip.ParseAddr(e.host)
				if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() || e.port != tier.Port || v.UpperNodeId == self || peers >= configir.MaxTierUppers {
					continue
				}
				peers++
			} else if !origins[e] {
				continue
			}
			seen[v.Id] = true
			target := pathTarget{e, v.Id, v.UpperNodeId, v.PlanVersion}
			targets = append(targets, target)
			if now.Before(p.until) {
				next[target] = p.results[target]
			}
		}
	}
	p.targets, p.results, p.until = targets, next, now.Add(90*time.Second)
}

func (p *pathProbes) report(now time.Time) []*nodev1.TierLatency {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !now.Before(p.until) {
		return nil
	}
	var out []*nodev1.TierLatency
	for _, t := range p.targets {
		if r := p.results[t]; r != nil && now.Sub(r.MeasuredAt.AsTime()) <= 90*time.Second {
			out = append(out, r)
		}
	}
	return out
}

func pathMedian(v []uint32) float64 {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	return float64(v[(len(v)-1)/2]+v[len(v)/2]) / 2
}

func pathWindow(t pathTarget, prev *nodev1.TierLatency, family, ms uint32, now time.Time) *nodev1.TierLatency {
	r := &nodev1.TierLatency{TargetId: t.id, UpperNodeId: t.upper, PlanVersion: t.version, AddressFamily: family, MeasuredAt: timestamppb.New(now), Ok: ms > 0, RttMs: ms}
	if family == 0 {
		r.AddressFamily = prev.GetAddressFamily()
	}
	if prev.GetAddressFamily() == 0 || prev.GetAddressFamily() == r.AddressFamily {
		for _, s := range prev.GetSamples() {
			if now.Sub(s.MeasuredAt.AsTime()) < 5*time.Minute {
				r.Samples = append(r.Samples, s)
			}
		}
	}
	r.Samples = append(r.Samples, &nodev1.TierProbeSample{MeasuredAt: r.MeasuredAt, RttMs: ms})
	var successes, diffs []uint32
	for _, s := range r.Samples {
		if s.RttMs == 0 {
			continue
		}
		if len(successes) > 0 {
			last := successes[len(successes)-1]
			diffs = append(diffs, max(last, s.RttMs)-min(last, s.RttMs))
		}
		successes = append(successes, s.RttMs)
	}
	r.Attempts = uint32(len(r.Samples))
	r.Successes = uint32(len(successes))
	r.LatencyP50Ms = uint32(pathMedian(successes))
	r.JitterMs = pathMedian(diffs)
	r.FailureRatio = float64(r.Attempts-r.Successes) / float64(r.Attempts)
	return r
}

func (a *Agent) pathLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.measurePaths(ctx, now)
		}
	}
}

func (a *Agent) measurePaths(ctx context.Context, now time.Time) {
	p := &a.tierPaths
	p.mu.Lock()
	endpoints := map[pathEndpoint][]pathTarget{}
	if now.Before(p.until) {
		for _, t := range p.targets {
			endpoints[t.pathEndpoint] = append(endpoints[t.pathEndpoint], t)
		}
	}
	p.mu.Unlock()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for e, targets := range endpoints {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			probe, cancel := context.WithTimeout(ctx, tierLatencyTimeout)
			defer cancel()
			var conn net.Conn
			var err error
			start := time.Now()
			if e.peer {
				var d net.Dialer
				conn, err = d.DialContext(probe, "tcp", net.JoinHostPort(e.host, strconv.Itoa(int(e.port))))
			} else {
				conn, err = a.originDialer()(probe, e.host, e.port)
			}
			var ms, family uint32
			ip, _ := netip.ParseAddr(e.host)
			if err == nil {
				ms = uint32(min(3000, max(1, time.Since(start).Milliseconds())))
				ip = conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
				_ = conn.Close()
			}
			if ip.IsValid() {
				family = 6
				if ip.Unmap().Is4() {
					family = 4
				}
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, t := range targets {
				if slices.Contains(p.targets, t) {
					p.results[t] = pathWindow(t, p.results[t], family, ms, now)
				}
			}
		})
	}
	wg.Wait()
}
