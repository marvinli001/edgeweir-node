package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	"github.com/marvinli001/edgeweir-node/internal/identity"
	"github.com/marvinli001/edgeweir-node/internal/pki/pkitest"
)

func tierActivationIdentity(t *testing.T, a *Agent) {
	t.Helper()
	ca, err := pkitest.NewCA("tier-test")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueServer([]string{"tier.example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		identity.CertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		identity.KeyFile:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		identity.CAFile:   ca.PEM,
	} {
		if err := fsutil.WriteFileAtomic(filepath.Join(a.cfg.StateDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func tierActivationPlan(revision uint64, listen bool, clients ...string) *configir.Plan {
	p := configir.Bootstrap(80)
	p.Revision = revision
	p.ContentHash = strings.Repeat("a", 64)
	p.Tier = &configir.Tier{Port: 8444, Listen: listen, Lower: true, Clients: clients}
	p.Sites = []configir.Site{{
		ID: "site", Domains: []configir.Domain{{Name: "tier.example"}},
		Tier: []configir.TierPeer{{ID: "u1", Address: "192.0.2.1", Port: 8444, CDNID: configir.CDNID("u1")}},
	}}
	return p
}

func TestTierActivationHotUpdatesAndLatestRole(t *testing.T) {
	a, eng, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	ctx := context.Background()
	if err := a.applyPlan(ctx, tierActivationPlan(1, true, "l1", "l2")); err != nil {
		t.Fatal(err)
	}
	conf := bytes.Clone(a.conf)
	reloads := eng.reloads
	a.reloadAfter = time.Now().Add(time.Hour)
	// This pending role change must never be queued as an executable plan.
	if err := a.applyPlan(ctx, tierActivationPlan(2, false)); !errors.Is(err, errReloadDeferred) {
		t.Fatalf("role change bypassed the reload interval: %v", err)
	}
	if len(dp.Table().TierClients) != 0 || dp.Table().Revision != 1 || eng.reloads != reloads {
		t.Fatal("pending listener removal retained a revoked client or applied a pending revision")
	}
	for revision := uint64(3); revision <= 12; revision++ {
		latest := tierActivationPlan(revision, true, "l2")
		latest.Tier.Lower = revision%2 == 0
		latest.Sites[0].Tier[0].Address = "192.0.2.2"
		latest.Sites[0].Domains[0].Name = "changed.example"
		if !latest.Tier.Lower {
			latest.Sites[0].Tier = nil
		}
		if err := a.applyPlan(ctx, latest); err != nil {
			t.Fatalf("hot update %d: %v", revision, err)
		}
		table := dp.Table()
		if eng.reloads != reloads || !bytes.Equal(a.conf, conf) || table.Revision != revision ||
			!slices.Equal(table.TierClients, []string{"l2"}) ||
			table.Sites[0].Domains[0].Name != "changed.example" ||
			!slices.Equal(table.Sites[0].Tier, latest.Sites[0].Tier) {
			t.Fatalf("hot update %d reloaded, delayed revocation or mixed snapshots", revision)
		}
	}
	if !strings.Contains(string(a.conf), "ssl_verify_client on;") ||
		!strings.Contains(string(a.conf), "proxy_ssl_verify on;") {
		t.Fatal("tier authentication disappeared")
	}
	a.reloadAfter = time.Time{}
	latest := tierActivationPlan(13, true, "l2")
	if err := a.applyPlan(ctx, latest); err != nil || eng.reloads != reloads {
		t.Fatalf("obsolete lower-only role was executed: %v", err)
	}
	a.reloadAfter = time.Time{}
	if err := a.applyPlan(ctx, tierActivationPlan(14, false)); err != nil ||
		eng.reloads != reloads+1 || len(dp.Table().TierClients) != 0 {
		t.Fatalf("latest lower-only role did not converge: %v", err)
	}
}

func TestTierRevocationFailureCannotRestoreGrants(t *testing.T) {
	a, eng, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	ctx := context.Background()
	if err := a.applyPlan(ctx, tierActivationPlan(1, true, "l1", "l2")); err != nil {
		t.Fatal(err)
	}
	reloads := eng.reloads
	a.reloadAfter = time.Now().Add(time.Hour)
	dp.FailNextPuts(1)
	a.cfg.PushTimeout = time.Nanosecond
	if err := a.applyPlan(ctx, tierActivationPlan(2, false)); err == nil {
		t.Fatal("failed revocation was ignored")
	}
	if len(a.desired.TierClients) != 0 || len(a.plan.Tier.Clients) != 0 ||
		a.plan.Revision != 1 || eng.reloads != reloads {
		t.Fatal("failed revocation restored grants or activated the pending role")
	}
	dp.FailNextPuts(0)
	if !a.reconcileDataPlane(ctx) || len(dp.Table().TierClients) != 0 {
		t.Fatal("reconciliation restored a revoked client")
	}
}

func TestTierLuaReleaseActivationAndRollback(t *testing.T) {
	a, eng, dp := listenerAgent(t)
	tierActivationIdentity(t, a)
	ctx := context.Background()
	a.cfg.Render.LuaDir = "/releases/old/lua"
	if err := a.applyPlan(ctx, tierActivationPlan(1, true, "l1")); err != nil {
		t.Fatal(err)
	}
	old := bytes.Clone(a.conf)
	reloads := eng.reloads
	a.cfg.Render.LuaDir = "/releases/new/lua"
	a.reloadAfter = time.Time{}
	if err := a.applyPlan(ctx, tierActivationPlan(2, true, "l1")); err != nil {
		t.Fatal(err)
	}
	if eng.reloads != reloads+1 || bytes.Equal(old, a.conf) ||
		!strings.Contains(string(a.conf), `lua_package_path "/releases/new/lua/?.lua;;";`) ||
		dp.Table().Revision != 2 {
		t.Fatal("new release did not activate its Lua path")
	}
	a.cfg.Render.LuaDir = "/releases/old/lua"
	eng.failTest = true
	a.reloadAfter = time.Time{}
	if err := a.applyPlan(ctx, tierActivationPlan(3, true, "l1")); err == nil ||
		eng.reloads != reloads+1 || dp.Table().Revision != 2 {
		t.Fatal("failed rollback precheck changed the live release")
	}
	eng.failTest = false
	a.reloadAfter = time.Time{}
	if err := a.applyPlan(ctx, tierActivationPlan(4, true, "l1")); err != nil ||
		eng.reloads != reloads+2 || !bytes.Equal(old, a.conf) {
		t.Fatalf("rollback did not reactivate the original Lua path: %v", err)
	}
}
