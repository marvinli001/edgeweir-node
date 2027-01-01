package agent

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/identity"
	"github.com/marvinli001/edgeweir-node/internal/pki"
	"github.com/marvinli001/edgeweir-node/internal/render"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Tiered cache (ADR-0073): nginx authenticates both ways with the node
// certificate. The agent copies it, its key and the node CA under the
// nginx prefix (names by the certificate's fingerprint, so a renewal
// changes nginx.conf), measures the round trip time to the console's
// latency targets and reports them with the heartbeat.

const (
	// tierLatencyInterval is how often the targets are measured.
	tierLatencyInterval = time.Minute
	// tierLatencyAttempts TCP handshakes per target and round; the fastest counts.
	tierLatencyAttempts = 3
	tierLatencyTimeout  = 3 * time.Second
	// tierLatencyMaxAge drops results not renewed for this long.
	tierLatencyMaxAge = 5 * time.Minute
	// tierLatencyParallel targets are measured at once.
	tierLatencyParallel = 16
)

// tierUpperCapable reports whether cert may serve TLS to lower tiers (its
// extended key usages include serverAuth).
func tierUpperCapable(cert *x509.Certificate) bool {
	return cert != nil && slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
}

// tierFeatures are the tiered cache's features of this node:
// tier-upper-v1 once its certificate can serve TLS.
func (a *Agent) tierFeatures() []string {
	if a.channel == nil {
		return nil
	}
	if id := a.channel.Identity(); id != nil && tierUpperCapable(id.Certificate) {
		return []string{configir.FeatureTierUpper, pathFeature, configir.FeatureL4RelayTCP, configir.FeatureL4RelayUDP}
	}
	return []string{pathFeature}
}

// prepareTier writes the copies of the node certificate, key and CA that
// nginx.conf names for plan's tiered cache and fills in their paths. Without
// an identity (not enrolled) the node takes no part in the tiered cache:
// its sites fetch from the origins.
func (a *Agent) prepareTier(plan *configir.Plan) error {
	if err := a.revokeTierClients(plan); err != nil {
		return err
	}
	t := plan.Tier
	if t == nil {
		return nil
	}
	store := identity.Store{Dir: a.cfg.StateDir}
	certPEM, certErr := os.ReadFile(store.Path(identity.CertFile))
	keyPEM, keyErr := os.ReadFile(store.Path(identity.KeyFile))
	caPEM, caErr := os.ReadFile(store.Path(identity.CAFile))
	var cert *x509.Certificate
	if certErr == nil {
		cert, certErr = pki.ParseCertificatePEM(certPEM)
	}
	if err := firstErr(certErr, keyErr, caErr); err != nil {
		plan.Warnings = append(plan.Warnings, "tiered cache off: node certificate unavailable: "+err.Error())
		plan.Tier = nil
		for i := range plan.Sites {
			plan.Sites[i].Tier = nil
		}
		return nil
	}
	// Keep the mTLS port measurable between promotions. An empty client
	// list still rejects all fetches until a validated plan names a lower.
	if t.Lower && len(t.LatencyTargets) > 0 && tierUpperCapable(cert) {
		t.Listen = true
	}
	if t.Listen && !tierUpperCapable(cert) {
		// Lower tiers would refuse it: the console names only tier-upper-v1
		// nodes, so this is a plan made before a renewal took effect.
		plan.Warnings = append(plan.Warnings, "tiered cache: this node's certificate cannot serve lower tiers until it is renewed")
		t.Listen = false
		t.Clients = nil
	}
	sum := sha256.Sum256(cert.Raw)
	certPath, keyPath, caPath := render.TierFiles(a.cfg.Render.Prefix, hex.EncodeToString(sum[:]))
	dir := filepath.Dir(certPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create tier certificate directory: %w", err)
	}
	user := a.cfg.Render.User
	if err := chownToUser(user, dir); err != nil {
		return err
	}
	if err := letWorkersIn(user, dir); err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{{certPath, certPEM, 0o644}, {keyPath, keyPEM, 0o600}, {caPath, caPEM, 0o644}} {
		if err := writeIfChanged(f.path, f.data, f.mode); err != nil {
			return fmt.Errorf("write tier certificate: %w", err)
		}
		if err := chownToUser(user, f.path); err != nil {
			return err
		}
	}
	t.CertPath, t.KeyPath, t.CAPath = certPath, keyPath, caPath
	return nil
}

// Revocations take effect on the live table even while a listener removal
// waits for a reload. Only the intersection with the old grants is published.
func (a *Agent) revokeTierClients(plan *configir.Plan) error {
	a.mu.Lock()
	current, table := a.plan, a.desired
	if current == nil || current.Tier == nil || table == nil {
		a.mu.Unlock()
		if plan.Revision == 0 || a.tierFence == nil {
			return nil
		}
		if plan.Revision > a.tierFence.Revision {
			next := *a.tierFence
			next.Revision, next.AcceptedRevision, next.AcceptedHash = plan.Revision, 0, ""
			next.Clients = []string{}
			for _, id := range a.tierFence.Clients {
				if plan.Tier != nil && plan.Tier.Listen && slices.Contains(plan.Tier.Clients, id) {
					next.Clients = append(next.Clients, id)
				}
			}
			a.tierFence, a.tierFenceDirty = &next, true
		}
		return a.persistTierFence()
	}
	a.mu.Unlock()
	loadErr := a.loadTierFence()
	var clients []string
	for _, id := range table.TierClients {
		if plan.Tier != nil && plan.Tier.Listen && slices.Contains(plan.Tier.Clients, id) {
			clients = append(clients, id)
		}
	}
	if loadErr != nil {
		clients = nil
	}
	fenceChanged := !slices.Equal(clients, table.TierClients)
	if fenceChanged || loadErr != nil || a.tierFence != nil && plan.Revision > a.tierFence.Revision {
		revision := plan.Revision
		if a.tierFence != nil {
			revision = max(revision, a.tierFence.Revision)
		}
		a.tierFence = &tierClientFence{
			NodeID: a.selfID(), Clients: append([]string{}, clients...), Revision: revision,
		}
		a.tierFenceLoaded, a.tierFenceDirty = true, true
	}
	persistErr := a.persistTierFence()
	if slices.Equal(clients, table.TierClients) {
		return errors.Join(loadErr, persistErr)
	}
	nextTable, nextPlan, nextTier := *table, *current, *current.Tier
	nextTable.TierClients, nextTier.Clients = clients, clients
	// A revocation-only table is not the complete accepted configuration.
	// Clearing its hash also makes reconciliation retry a failed push.
	nextTable.ContentHash = ""
	nextPlan.Tier = &nextTier
	a.mu.Lock()
	a.desired, a.plan = &nextTable, &nextPlan
	a.mu.Unlock()
	if !a.engine.Running() {
		return errors.Join(loadErr, persistErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.PushTimeout)
	defer cancel()
	if err := a.pushWithRetry(ctx, &nextTable); err != nil {
		a.setDataPlaneHealthy(false)
		return errors.Join(loadErr, persistErr, fmt.Errorf("revoke tier clients before listener change: %w", err))
	}
	return errors.Join(loadErr, persistErr)
}

// Recovery can retain old listeners and routes, but cannot restore grants that
// were already removed from the live desired table.
func restrictTierClients(plan *configir.Plan, allowed []string) (*configir.Plan, bool) {
	if plan == nil || plan.Tier == nil {
		return plan, false
	}
	var clients []string
	for _, id := range plan.Tier.Clients {
		if slices.Contains(allowed, id) {
			clients = append(clients, id)
		}
	}
	if slices.Equal(clients, plan.Tier.Clients) {
		return plan, false
	}
	next, tier := *plan, *plan.Tier
	tier.Clients = clients
	next.Tier = &tier
	next.ContentHash = ""
	return &next, true
}

// pruneTierFiles removes the copies of earlier certificates.
func pruneTierFiles(dir string, keep ...string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if !slices.Contains(keep, p) {
			_ = os.Remove(p)
		}
	}
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// reapplyAfterRenewal renders the current plan again when the tiered cache
// uses the node certificate, so that nginx serves and presents the renewed
// one.
func (a *Agent) reapplyAfterRenewal(ctx context.Context) {
	a.activationMu.Lock()
	defer a.activationMu.Unlock()
	plan := a.plan
	if plan == nil || plan.Tier == nil {
		return
	}
	// prepareTier updates paths and can disable the tier on missing keys.
	next, tier := *plan, *plan.Tier
	next.Tier = &tier
	next.Sites = slices.Clone(plan.Sites)
	next.Warnings = slices.Clone(plan.Warnings)
	if err := a.applyPlanLocked(ctx, &next, false); err != nil {
		a.mu.Lock()
		a.tierRefresh = true
		a.mu.Unlock()
		a.log.Warn("cannot serve the renewed certificate to the tiered cache", "err", err)
	}
}

// tierLatencies holds the latest measurement of each target.
type tierLatencies struct {
	mu      sync.Mutex
	results map[configir.TierLatencyTarget]*nodev1.TierLatency
}

func (l *tierLatencies) set(target configir.TierLatencyTarget, r *nodev1.TierLatency) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.results == nil {
		l.results = map[configir.TierLatencyTarget]*nodev1.TierLatency{}
	}
	l.results[target] = r
}

// report returns the results of the targets still configured, measured in
// the last tierLatencyMaxAge, sorted by target id.
func (l *tierLatencies) report(targets []configir.TierLatencyTarget, now time.Time) []*nodev1.TierLatency {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []*nodev1.TierLatency
	for _, t := range targets {
		r := l.results[t]
		if r != nil && now.Sub(r.GetMeasuredAt().AsTime()) <= tierLatencyMaxAge {
			out = append(out, r)
		}
	}
	return out
}

// tierTargets are the latency targets of the applied plan.
func (a *Agent) tierTargets() []configir.TierLatencyTarget {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.plan == nil || a.plan.Tier == nil {
		return nil
	}
	return a.plan.Tier.LatencyTargets
}

// tierLatencyLoop measures the latency targets every tierLatencyInterval.
func (a *Agent) tierLatencyLoop(ctx context.Context) {
	t := time.NewTimer(jittered(10 * time.Second))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.measureTierTargets(ctx, a.tierTargets())
		t.Reset(jittered(tierLatencyInterval))
	}
}

func (a *Agent) measureTierTargets(ctx context.Context, targets []configir.TierLatencyTarget) {
	var next tierLatencies
	sem := make(chan struct{}, tierLatencyParallel)
	var wg sync.WaitGroup
	for _, target := range targets {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			next.set(target, measureTierTarget(ctx, a.originDialer(), target))
		})
	}
	wg.Wait()
	a.tierLatency.mu.Lock()
	a.tierLatency.results = next.results
	a.tierLatency.mu.Unlock()
}

// originDialer resolves and connects like the origin layer would: the
// names through the system resolver, every address checked against the
// origin address policy.
func (a *Agent) originDialer() func(ctx context.Context, host string, port uint32) (net.Conn, error) {
	var allowed []string
	a.mu.Lock()
	if a.plan != nil {
		allowed = a.plan.OriginAllowedCIDRs
	}
	a.mu.Unlock()
	policy, _, _ := configir.NewAddressPolicy(allowed)
	return func(ctx context.Context, host string, port uint32) (net.Conn, error) {
		var d net.Dialer
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if policy.Forbidden(ip.Unmap()) {
				continue
			}
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), strconv.FormatUint(uint64(port), 10)))
		}
		return nil, fmt.Errorf("no usable address for %s", host)
	}
}

// measureTierTarget returns the fastest of tierLatencyAttempts TCP
// handshakes to target.
func measureTierTarget(ctx context.Context, dial func(context.Context, string, uint32) (net.Conn, error), target configir.TierLatencyTarget) *nodev1.TierLatency {
	best := time.Duration(-1)
	for range tierLatencyAttempts {
		actx, cancel := context.WithTimeout(ctx, tierLatencyTimeout)
		start := time.Now()
		conn, err := dial(actx, target.Host, target.Port)
		took := time.Since(start)
		cancel()
		if err != nil {
			continue
		}
		_ = conn.Close()
		if best < 0 || took < best {
			best = took
		}
	}
	r := &nodev1.TierLatency{TargetId: target.ID, MeasuredAt: timestamppb.Now()}
	if best >= 0 {
		r.Ok = true
		r.RttMs = uint32(max(best.Milliseconds(), 1))
	}
	return r
}

// tierStatuses are the keys of MinuteStats.tier_fetches and tier_served
// (edgeweir.tier.STATUSES, FALLBACK and "-").
var tierStatuses = map[string]bool{"HIT": true, "MISS": true, "EXPIRED": true, "STALE": true, "UPDATING": true,
	"REVALIDATED": true, "BYPASS": true, "origin": true, "-": true}

// tierCounters keeps the known keys of a tier counter map (nil when empty).
func tierCounters(in map[string]uint64) map[string]uint64 {
	var out map[string]uint64
	for k, v := range in {
		if tierStatuses[k] && v > 0 {
			if out == nil {
				out = map[string]uint64{}
			}
			out[k] = v
		}
	}
	return out
}
