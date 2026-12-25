package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/configstore"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/hostinfo"
)

func tierRollbackConfig(t *testing.T, revision uint64, clients ...string) *nodev1.NodeConfig {
	t.Helper()
	cfg := &nodev1.NodeConfig{
		Revision: revision,
		Listeners: []*nodev1.Listener{{
			Port: 80, Protocol: nodev1.ListenerProtocol_LISTENER_PROTOCOL_HTTP,
		}},
		Sites: []*nodev1.Site{{
			Id: "site", Enabled: true, Domains: []*nodev1.Domain{{Name: "tier.example"}},
			OriginPool: &nodev1.OriginPool{
				Id: "pool", Policy: nodev1.LoadBalancePolicy_LOAD_BALANCE_POLICY_WEIGHTED_RANDOM,
				Origins: []*nodev1.Origin{{
					Id: "origin", Address: "192.0.2.10", Port: 80,
					Scheme: nodev1.OriginScheme_ORIGIN_SCHEME_HTTP, Weight: 1,
				}},
			},
			TierPlanId: "plan",
		}},
		TieredCache: &nodev1.TieredCache{
			Port: 8444,
			Nodes: []*nodev1.TierNode{
				{Id: "A"}, {Id: "B"}, {Id: "C"}, {Id: "upper", Address: "192.0.2.1"},
			},
			Plans: []*nodev1.TierPlan{{Id: "plan"}},
		},
	}
	for _, id := range clients {
		cfg.TieredCache.Plans[0].Hops = append(cfg.TieredCache.Plans[0].Hops,
			&nodev1.TierHop{NodeId: id, UpperNodeIds: []string{"upper"}})
	}
	var err error
	cfg.ContentHash, err = configir.ContentHash(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestTierRevocationLKGFailureRollback(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	first := tierRollbackConfig(t, 1, "A", "B")
	a.consider(ctx, first)
	if a.appliedRevision() != 1 || !slices.Equal(dp.Table().TierClients, []string{"A", "B"}) {
		t.Fatalf("initial configuration failed: %s", a.message)
	}
	// A directory at the backup path makes both candidate and rollback saves
	// fail without removing the original current configuration.
	blocked := filepath.Join(a.lkg.Dir, configstore.PreviousFile)
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	next := tierRollbackConfig(t, 2, "A")
	a.consider(ctx, next)
	if a.state != nodev1.ApplyState_APPLY_STATE_FAILED ||
		!strings.Contains(a.message, "cannot persist last-known-good configuration") ||
		a.appliedRevision() != 1 {
		t.Fatalf("persistence failure not reported: %s", a.message)
	}
	if !slices.Equal(dp.Table().TierClients, []string{"A"}) ||
		!slices.Equal(a.plan.Tier.Clients, []string{"A"}) ||
		!slices.Equal(a.desired.TierClients, []string{"A"}) {
		t.Fatalf("rollback restored a revoked identity: live=%v plan=%v desired=%v",
			dp.Table().TierClients, a.plan.Tier.Clients, a.desired.TierClients)
	}
	if a.plan.ContentHash != "" || a.desired.ContentHash != "" {
		t.Fatal("partial rollback claimed the original configuration hash")
	}
	if !a.reconcileDataPlane(ctx) || !slices.Equal(dp.Table().TierClients, []string{"A"}) {
		t.Fatal("reconciliation restored a revoked identity")
	}
	stored, _, err := a.lkg.Load()
	if err != nil || len(stored.GetTieredCache().GetPlans()[0].GetHops()) != 2 {
		t.Fatalf("fixture did not retain the unsafe disk LKG: %v", err)
	}
}

func TestTierRevocationLKGRestart(t *testing.T) {
	for _, backup := range []bool{false, true} {
		name := "current"
		if backup {
			name = "previous"
		}
		t.Run(name, func(t *testing.T) {
			a, eng, dp := listenerAgent(t)
			tierActivationIdentity(t, a)
			a.nodeID = "upper"
			ctx := context.Background()
			first := tierRollbackConfig(t, 1, "A", "B")
			a.consider(ctx, first)
			if a.appliedRevision() != 1 {
				t.Fatal(a.message)
			}
			blocked := filepath.Join(a.lkg.Dir, configstore.PreviousFile)
			if err := os.Mkdir(blocked, 0o700); err != nil {
				t.Fatal(err)
			}
			a.consider(ctx, tierRollbackConfig(t, 2, "A"))
			if a.state != nodev1.ApplyState_APPLY_STATE_FAILED {
				t.Fatal("fixture did not fail LKG persistence")
			}
			if backup {
				if err := os.Remove(blocked); err != nil {
					t.Fatal(err)
				}
				if err := a.lkg.Save(first); err != nil {
					t.Fatal(err)
				}
				if err := fsutil.WriteFileAtomic(filepath.Join(a.lkg.Dir, configstore.CurrentFile), []byte("corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			restarted := New(a.cfg, eng, dataplane.NewClient(dp.Socket), a.log)
			t.Cleanup(restarted.health.Close)
			t.Cleanup(func() {
				if restarted.reloadTimer != nil {
					restarted.reloadTimer.Stop()
				}
			})
			restarted.nodeID = "upper"
			restarted.serveInitialConfig(ctx)
			if restarted.appliedRevision() != 1 || !slices.Equal(dp.Table().TierClients, []string{"A"}) ||
				restarted.state != nodev1.ApplyState_APPLY_STATE_FAILED ||
				!strings.Contains(restarted.message, "tier") {
				t.Fatalf("offline restart restored stale grants or hid the restriction: clients=%v state=%v message=%s",
					dp.Table().TierClients, restarted.state, restarted.message)
			}
			if !restarted.reconcileDataPlane(ctx) || !slices.Equal(dp.Table().TierClients, []string{"A"}) {
				t.Fatal("offline reconciliation restored disk grants")
			}
			if !backup {
				if err := os.Remove(blocked); err != nil {
					t.Fatal(err)
				}
			}
			restarted.consider(ctx, tierRollbackConfig(t, 2, "A"))
			if restarted.state != nodev1.ApplyState_APPLY_STATE_APPLIED ||
				restarted.appliedRevision() != 2 ||
				!slices.Equal(dp.Table().TierClients, []string{"A"}) {
				t.Fatalf("confirmed current configuration could not authorize clients: %s", restarted.message)
			}
		})
	}
}

func TestTierLKGConfirmSameRevision(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	cfg := tierRollbackConfig(t, 1, "A", "B")
	if err := a.lkg.Save(cfg); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plan, err := configir.Build(cfg, a.buildOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.applyPlan(ctx, plan); err != nil {
		t.Fatal(err)
	}
	restricted, _ := restrictTierClients(plan, []string{"A"})
	if err := a.applyPlan(ctx, restricted); err != nil {
		t.Fatal(err)
	}
	restarted := restartTierAgent(t, a)
	a = restarted
	a.serveInitialConfig(ctx)
	if !slices.Equal(dp.Table().TierClients, []string{"A"}) || !a.tierRestorePending {
		t.Fatal("offline LKG ignored the actual revocation fence")
	}
	// consider receives a verified current snapshot from the console, even
	// when its revision and hash match the disk LKG.
	a.consider(ctx, cfg)
	if a.state != nodev1.ApplyState_APPLY_STATE_APPLIED || a.tierRestorePending ||
		!slices.Equal(dp.Table().TierClients, []string{"A", "B"}) {
		t.Fatalf("confirmed unchanged configuration remained blocked: %s", a.message)
	}
}

func restartTierAgent(t *testing.T, a *Agent) *Agent {
	t.Helper()
	next := New(a.cfg, a.engine, a.dp, a.log)
	next.nodeID = a.nodeID
	t.Cleanup(next.health.Close)
	t.Cleanup(func() {
		if next.reloadTimer != nil {
			next.reloadTimer.Stop()
		}
	})
	return next
}

func TestTierLKGOfflineKeepsAcceptedGrants(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	a.consider(ctx, tierRollbackConfig(t, 1, "A", "B"))
	if a.appliedRevision() != 1 {
		t.Fatal(a.message)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.StateDir, "tier-client-fence.json")); !os.IsNotExist(err) {
		t.Fatalf("initial grants created a revocation fence: %v", err)
	}
	next := restartTierAgent(t, a)
	next.serveInitialConfig(ctx)
	if !slices.Equal(dp.Table().TierClients, []string{"A", "B"}) ||
		next.state != nodev1.ApplyState_APPLY_STATE_APPLIED || next.tierRestorePending {
		t.Fatalf("normal offline LKG lost accepted grants: clients=%v message=%s", dp.Table().TierClients, next.message)
	}
}

func TestTierFenceConfirmedLKGKeepsGrants(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	a.consider(ctx, tierRollbackConfig(t, 1, "A", "B"))
	a.consider(ctx, tierRollbackConfig(t, 2, "A"))
	next := restartTierAgent(t, a)
	next.serveInitialConfig(ctx)
	if next.appliedRevision() != 2 || next.state != nodev1.ApplyState_APPLY_STATE_APPLIED ||
		!slices.Equal(dp.Table().TierClients, []string{"A"}) || next.tierRestorePending {
		t.Fatalf("confirmed LKG was treated as unconfirmed: %s", next.message)
	}
	next.consider(ctx, tierRollbackConfig(t, 3, "A", "B"))
	if next.appliedRevision() != 3 || next.state != nodev1.ApplyState_APPLY_STATE_APPLIED {
		t.Fatal(next.message)
	}
	again := restartTierAgent(t, next)
	again.serveInitialConfig(ctx)
	if again.appliedRevision() != 3 || again.state != nodev1.ApplyState_APPLY_STATE_APPLIED ||
		!slices.Equal(dp.Table().TierClients, []string{"A", "B"}) {
		t.Fatalf("confirmed regrant did not survive restart: %s", again.message)
	}
}

func TestTierFencePersistenceFailureStillRevokes(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	a.consider(ctx, tierRollbackConfig(t, 1, "A", "B"))
	path := filepath.Join(a.cfg.StateDir, "tier-client-fence.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	next := tierRollbackConfig(t, 2, "A")
	a.consider(ctx, next)
	if a.state != nodev1.ApplyState_APPLY_STATE_FAILED || a.appliedRevision() != 1 ||
		!strings.Contains(a.message, "persist tier revocation fence") ||
		!slices.Equal(dp.Table().TierClients, []string{"A"}) ||
		!slices.Equal(a.desired.TierClients, []string{"A"}) {
		t.Fatalf("unpersistable revocation was ignored or left grants live: clients=%v message=%s",
			dp.Table().TierClients, a.message)
	}
	if !a.reconcileDataPlane(ctx) || !slices.Equal(dp.Table().TierClients, []string{"A"}) {
		t.Fatal("reconciliation discarded the unpersisted revocation")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.consider(ctx, next)
	if a.state != nodev1.ApplyState_APPLY_STATE_APPLIED || a.appliedRevision() != 2 {
		t.Fatalf("disk recovery did not retry the fence: %s", a.message)
	}
	restarted := restartTierAgent(t, a)
	restarted.serveInitialConfig(ctx)
	if !slices.Equal(dp.Table().TierClients, []string{"A"}) ||
		restarted.state != nodev1.ApplyState_APPLY_STATE_APPLIED {
		t.Fatalf("retried fence did not survive restart: %s", restarted.message)
	}
}

func TestTierFenceSurvivesFailedLKGAndRollbackWrites(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	a.consider(ctx, tierRollbackConfig(t, 1, "A", "B"))
	if err := os.Mkdir(filepath.Join(a.lkg.Dir, configstore.PreviousFile), 0o700); err != nil {
		t.Fatal(err)
	}
	a.consider(ctx, tierRollbackConfig(t, 2, "A"))
	path := filepath.Join(a.cfg.StateDir, "tier-client-fence.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fence struct {
		Clients []string `json:"clients"`
	}
	if err := json.Unmarshal(raw, &fence); err != nil || !slices.Equal(fence.Clients, []string{"A"}) {
		t.Fatalf("partial revocation was not persisted: %s, %v", raw, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("fence permissions: %v, %v", info, err)
	}
	a.consider(ctx, tierRollbackConfig(t, 3, "A", "B"))
	after, err := os.ReadFile(path)
	var afterFence tierClientFence
	parseErr := json.Unmarshal(after, &afterFence)
	if err != nil || parseErr != nil || !slices.Equal(afterFence.Clients, []string{"A"}) ||
		afterFence.Revision != 3 || afterFence.AcceptedRevision != 0 || afterFence.AcceptedHash != "" ||
		!slices.Equal(dp.Table().TierClients, []string{"A"}) {
		t.Fatalf("failed persistence widened the durable fence: %s, %v", after, err)
	}
}

func TestTierFenceOldSnapshotCannotRegrant(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	first := tierRollbackConfig(t, 1, "A", "B")
	a.consider(ctx, first)
	if err := os.Mkdir(filepath.Join(a.lkg.Dir, configstore.PreviousFile), 0o700); err != nil {
		t.Fatal(err)
	}
	a.consider(ctx, tierRollbackConfig(t, 2, "A"))
	next := restartTierAgent(t, a)
	next.serveInitialConfig(ctx)
	next.consider(ctx, first)
	if !slices.Equal(dp.Table().TierClients, []string{"A"}) ||
		next.state != nodev1.ApplyState_APPLY_STATE_FAILED ||
		!strings.Contains(next.message, "predates tier revocation") {
		t.Fatalf("old snapshot bypassed a known newer revocation: clients=%v message=%s",
			dp.Table().TierClients, next.message)
	}
}

func TestTierFenceBootstrapRejectsOldSnapshot(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	if err := a.writeTierFence(&tierClientFence{NodeID: "upper", Clients: []string{"A"}, Revision: 2}); err != nil {
		t.Fatal(err)
	}
	next := restartTierAgent(t, a)
	next.serveInitialConfig(context.Background())
	old := tierRollbackConfig(t, 1, "A", "B")
	next.consider(context.Background(), old)
	if next.appliedRevision() == 1 || slices.Contains(dp.Table().TierClients, "B") ||
		!strings.Contains(next.message, "predates tier revocation") {
		t.Fatalf("bootstrap bypassed disk fence: clients=%v message=%s", dp.Table().TierClients, next.message)
	}
	if err := next.confirmTierFence(old); err == nil {
		t.Fatal("confirmation accepted a revision older than the revocation fence")
	}
}

func TestTierFenceDeferredTargetAdvancesRevision(t *testing.T) {
	a, eng, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	a.consider(ctx, tierRollbackConfig(t, 1, "A", "B"))
	a.dpHealthy = true
	a.engine = &memoryEngine{listenerEngine: eng, alive: true}
	ConfigureReloadMemoryForTest(a, func() hostinfo.ReloadMemory { return testReloadMemory(0) }, false)
	second := tierRollbackConfig(t, 2, "A", "C")
	second.Listeners[0].Port = 81
	second.ContentHash, _ = configir.ContentHash(second)
	a.reloadAfter = time.Time{}
	a.consider(ctx, second)
	if !slices.Equal(dp.Table().TierClients, []string{"A"}) || a.tierFence == nil {
		t.Fatal("fixture did not defer a new grant after revocation")
	}
	third := tierRollbackConfig(t, 3, "A")
	third.Listeners[0].Port = 82
	third.ContentHash, _ = configir.ContentHash(third)
	a.consider(ctx, third)
	if a.tierFence.Revision != 3 {
		t.Fatalf("unchanged live allow list left stale revision %d", a.tierFence.Revision)
	}
	a.consider(ctx, second)
	if slices.Contains(dp.Table().TierClients, "C") || !strings.Contains(a.message, "predates tier revocation") {
		t.Fatalf("late deferred snapshot regained C: %s", a.message)
	}
	restarted := restartTierAgent(t, a)
	restarted.serveInitialConfig(ctx)
	restarted.consider(ctx, second)
	if restarted.tierFence.Revision != 3 || slices.Contains(dp.Table().TierClients, "C") ||
		!strings.Contains(restarted.message, "predates tier revocation") {
		t.Fatal("deferred target watermark did not survive restart")
	}
}

func TestTierFenceUnreadableRestartRestrictsOnlyAffectedLKG(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	a.nodeID = "upper"
	ctx := context.Background()
	a.consider(ctx, tierRollbackConfig(t, 1, "A", "B"))
	path := filepath.Join(a.cfg.StateDir, "tier-client-fence.json")
	if err := fsutil.WriteFileAtomic(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	next := restartTierAgent(t, a)
	next.serveInitialConfig(ctx)
	if len(dp.Table().TierClients) != 0 || next.state != nodev1.ApplyState_APPLY_STATE_FAILED ||
		!strings.Contains(next.message, "invalid tier revocation fence") {
		t.Fatalf("corrupt fence was ignored: clients=%v message=%s", dp.Table().TierClients, next.message)
	}
}

func TestTierPartialRevocationPushFailureReconcile(t *testing.T) {
	a, _, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	ctx := context.Background()
	if err := a.applyPlan(ctx, tierActivationPlan(1, true, "A", "B")); err != nil {
		t.Fatal(err)
	}
	dp.FailNextPuts(1)
	a.cfg.PushTimeout = time.Nanosecond
	if err := a.applyPlan(ctx, tierActivationPlan(2, true, "A")); err == nil {
		t.Fatal("failed partial revocation was ignored")
	}
	if !slices.Equal(a.desired.TierClients, []string{"A"}) ||
		!slices.Equal(a.plan.Tier.Clients, []string{"A"}) {
		t.Fatal("failed push discarded the partial revocation")
	}
	dp.FailNextPuts(0)
	a.cfg.PushTimeout = time.Second
	if !a.reconcileDataPlane(ctx) || !slices.Equal(dp.Table().TierClients, []string{"A"}) {
		t.Fatal("reconciliation did not apply the partial revocation")
	}
}
