package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/configstore"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/hostinfo"
	"github.com/marvinli001/edgeweir-node/internal/render"
)

func ConfigureReloadMemoryForTest(a *Agent, probe func() hostinfo.ReloadMemory, retry bool) {
	a.activationMu.Lock()
	if probe != nil {
		a.reloadMemory().probe = probe
		// Keep exact gate-phase injection independent of periodic sampling.
		a.reloadMemory().sampledAt = time.Now()
	}
	if retry {
		a.reloadAfter = time.Time{}
	}
	a.activationMu.Unlock()
	if retry {
		a.triggerSync()
	}
}

type memoryEngine struct {
	*listenerEngine
	alive bool
	tests int
}

func (e *memoryEngine) Running() bool { return e.alive }
func (e *memoryEngine) Test(ctx context.Context, name string) error {
	e.tests++
	return e.listenerEngine.Test(ctx, name)
}
func (e *memoryEngine) Reload(ctx context.Context) error {
	e.alive = true
	return e.listenerEngine.Reload(ctx)
}

func healthyMemoryAgent(t *testing.T) (*Agent, *memoryEngine) {
	t.Helper()
	a, eng, _ := listenerAgent(t)
	previous := configir.Bootstrap(80)
	previous.Revision = 7
	if err := a.applyPlan(context.Background(), previous); err != nil {
		t.Fatal(err)
	}
	a.applied = &nodev1.NodeConfig{Revision: previous.Revision}
	a.dpHealthy = true
	a.reloadAfter = time.Time{}
	engine := &memoryEngine{listenerEngine: eng, alive: true}
	a.engine = engine
	return a, engine
}

func testReloadMemory(available uint64) hostinfo.ReloadMemory {
	return hostinfo.ReloadMemory{Total: 940 << 20, Available: available, Complete: true}
}

type processMemoryEngine struct {
	*memoryEngine
	reads int
}

func (e *processMemoryEngine) ProcessID() int {
	e.reads++
	return 0
}

func TestReloadMemoryProcessSamplesOnlyOnLimitedAnomalies(t *testing.T) {
	a, engine := healthyMemoryAgent(t)
	e := &processMemoryEngine{memoryEngine: engine}
	a.engine = e
	state := a.reloadMemory()
	state.probe = func() hostinfo.ReloadMemory { return testReloadMemory(256 << 20) }
	now := time.Now()
	a.sampleReloadMemory(now)
	if e.reads != 0 {
		t.Fatal("normal periodic sample collected process memory")
	}
	state.probe = func() hostinfo.ReloadMemory { return testReloadMemory(0) }
	a.sampleReloadMemory(now.Add(time.Minute))
	a.sampleReloadMemory(now.Add(90 * time.Second))
	if e.reads != 1 {
		t.Fatal("anomaly process sampling did not share the log rate limit")
	}
	next := configir.Bootstrap(81)
	next.Revision = 8
	state.since = now
	state.phase = "activate"
	a.reportReloadMemoryDeferred(next, now.Add(90*time.Second))
	if e.reads != 1 {
		t.Fatal("deferral bypassed periodic anomaly rate limit")
	}
	a.reportReloadMemoryDeferred(next, now.Add(2*time.Minute))
	if e.reads != 2 {
		t.Fatal("deferral log omitted process memory after rate limit expired")
	}
}

func TestReloadMemoryAdmissionBoundaries(t *testing.T) {
	if reloadMemoryReserve+reloadMemoryTest != 160<<20 || reloadMemoryReserve+reloadMemoryHUP != 224<<20 {
		t.Fatal("synthetic-fixture admission budgets changed without updating acceptance")
	}
	for _, phase := range []string{"precheck", "activate"} {
		need := uint64(reloadMemoryReserve + reloadMemoryTest)
		if phase == "activate" {
			need = reloadMemoryReserve + reloadMemoryHUP
		}
		if got := reloadMemoryReason(testReloadMemory(need-1), phase); got != "insufficient_ram" {
			t.Fatalf("%s below budget: %s", phase, got)
		}
		if got := reloadMemoryReason(testReloadMemory(need), phase); got != "" {
			t.Fatalf("%s exact budget: %s", phase, got)
		}
	}
	for _, memory := range []hostinfo.ReloadMemory{
		{Total: 940 << 20, Available: 512 << 20},
		{Total: 940 << 20, Available: 512 << 20, Complete: true, SomeAvg10: 10},
		{Total: 940 << 20, Available: 512 << 20, Complete: true, FullAvg10: 1},
	} {
		if got := reloadMemoryReason(memory, "activate"); got == "" {
			t.Fatalf("unsafe admission: %+v", memory)
		}
	}
}

func TestReloadMemoryPeriodicSamplesBeforeStructuralChange(t *testing.T) {
	a, _ := healthyMemoryAgent(t)
	state := a.reloadMemory()
	calls := 0
	state.probe = func() hostinfo.ReloadMemory {
		calls++
		return testReloadMemory(256 << 20)
	}
	now := time.Now()
	a.activationMu.Lock()
	a.sampleReloadMemory(now)
	a.activationMu.Unlock()
	if calls != 0 {
		t.Fatal("periodic sampler bypassed activation serialization")
	}
	for i := range 40 {
		at := now.Add(time.Duration(i) * time.Minute)
		a.sampleReloadMemory(at)
		a.sampleReloadMemory(at.Add(30 * time.Second))
	}
	if calls != 40 || state.count != 32 {
		t.Fatalf("sampling not limited and bounded: calls=%d count=%d", calls, state.count)
	}
	recent := state.recent()
	if recent[0].Phase != "periodic" || recent[0].Revision != 7 ||
		!recent[0].At.Equal(now.Add(8*time.Minute)) {
		t.Fatal("long idle interval did not retain periodic history")
	}
	var logs bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	state.probe = func() hostinfo.ReloadMemory { return testReloadMemory(0) }
	next := configir.Bootstrap(81)
	next.Revision = 8
	if err := a.guardReloadMemory(next, "activate", false); !errors.Is(err, errReloadDeferred) {
		t.Fatalf("pressure was not deferred: %v", err)
	}
	if len(state.before) != 8 || state.before[0].Phase != "periodic" ||
		!strings.Contains(logs.String(), reloadMemoryBudgetSource) {
		t.Fatal("deferral lost pre-pressure samples or budget provenance")
	}
}

func TestReloadMemoryBothGatesKeepLKG(t *testing.T) {
	for _, phase := range []string{"precheck", "activate"} {
		t.Run(phase, func(t *testing.T) {
			a, eng := healthyMemoryAgent(t)
			old := bytes.Clone(a.conf)
			before := eng.reloads
			calls := 0
			a.reloadMemory().probe = func() hostinfo.ReloadMemory {
				calls++
				if phase == "activate" && calls == 1 {
					return testReloadMemory(256 << 20)
				}
				return testReloadMemory(16 << 20)
			}
			next := configir.Bootstrap(81)
			next.Revision = 8
			err := a.applyPlan(context.Background(), next)
			if !errors.Is(err, errReloadDeferred) || eng.reloads != before || eng.tests != calls-1 {
				t.Fatalf("gate %s: err=%v tests=%d reloads=%d calls=%d", phase, err, eng.tests, eng.reloads, calls)
			}
			file, _ := os.ReadFile(a.cfg.ConfPath)
			if !bytes.Equal(file, old) || !bytes.Equal(a.conf, old) || a.desired.Revision != 7 || a.applied.Revision != 7 {
				t.Fatal("deferred candidate changed LKG")
			}
			if _, err := os.Stat(a.cfg.ConfPath + ".next"); !os.IsNotExist(err) {
				t.Fatalf("candidate remained: %v", err)
			}
			if a.reloadBackoff != 0 || a.state != nodev1.ApplyState_APPLY_STATE_FAILED {
				t.Fatal("memory deferral confused with HUP or silently applied")
			}
			retry := a.reloadAfter
			next.Revision = 9
			if err := a.applyPlan(context.Background(), next); !errors.Is(err, errReloadDeferred) || calls != eng.tests+1 || a.reloadAfter != retry {
				t.Fatalf("cooldown repeated precheck or extended retry: %v", err)
			}
			hot := configir.Bootstrap(80)
			hot.Revision = 10
			if err := a.applyPlan(context.Background(), hot); err != nil || a.desired.Revision != 10 || eng.reloads != before {
				t.Fatalf("hot update blocked: %v", err)
			}
			if a.memoryReload.since.IsZero() || a.reloadAfter != retry {
				t.Fatal("same-bytes hot update erased the structural retry")
			}
			a.reloadAfter = time.Time{}
			a.reloadMemory().probe = func() hostinfo.ReloadMemory { return testReloadMemory(256 << 20) }
			next.Revision = 11
			if err := a.applyPlan(context.Background(), next); err != nil || a.desired.Revision != 11 || !a.memoryReload.since.IsZero() {
				t.Fatalf("recovery did not converge: %v", err)
			}
		})
	}
}

func TestReloadMemoryRecoveryAndLateHUP(t *testing.T) {
	for _, recovery := range []string{"dead", "restoring", "unhealthy", "first configuration", "late", "standard"} {
		t.Run(recovery, func(t *testing.T) {
			a, eng := healthyMemoryAgent(t)
			next := configir.Bootstrap(81)
			next.Revision = 8
			a.reloadMemory().probe = func() hostinfo.ReloadMemory {
				if recovery == "standard" {
					return hostinfo.ReloadMemory{Total: 1 << 30, Complete: true}
				}
				t.Fatal("recovery path probed memory gate")
				return hostinfo.ReloadMemory{}
			}
			switch recovery {
			case "dead":
				eng.alive = false
				a.reloadAfter = time.Now().Add(time.Hour)
			case "restoring":
				a.reloadAfter = time.Now().Add(time.Hour)
			case "unhealthy":
				a.dpHealthy = false
				a.memoryReload.since = time.Now()
				a.reloadAfter = time.Now().Add(time.Hour)
			case "first configuration":
				a.applied = nil
			case "late":
				conf, err := render.Render(a.cfg.Render, next)
				if err != nil {
					t.Fatal(err)
				}
				eng.dp.LoadConf(render.ConfID(conf))
				a.reloadBackoff = time.Minute
				a.reloadAfter = time.Now().Add(time.Hour)
			}
			a.activationMu.Lock()
			err := a.applyPlanLocked(context.Background(), next, recovery == "restoring")
			a.activationMu.Unlock()
			if err != nil || a.desired.Revision != 8 {
				t.Fatalf("recovery %s: %v", recovery, err)
			}
		})
	}
}

func TestReloadMemoryHighBudgetBothGates(t *testing.T) {
	for _, phase := range []string{"precheck", "activate"} {
		t.Run(phase, func(t *testing.T) {
			a, eng := healthyMemoryAgent(t)
			before := eng.reloads
			calls := 0
			a.reloadMemory().probe = func() hostinfo.ReloadMemory {
				calls++
				available := uint64(20 << 20)
				if phase == "activate" && calls == 1 {
					available = 256 << 20
				}
				return hostinfo.ReloadMemory{
					Total: 8 << 30, CgroupHigh: 940 << 20, HighLimited: true,
					Available: available, Complete: true,
				}
			}
			next := configir.Bootstrap(81)
			next.Revision = 8
			if err := a.applyPlan(context.Background(), next); !errors.Is(err, errReloadDeferred) ||
				eng.reloads != before || eng.tests != calls-1 || a.desired.Revision != 7 {
				t.Fatalf("high-only budget bypassed %s: err=%v tests=%d reloads=%d calls=%d",
					phase, err, eng.tests, eng.reloads, calls)
			}
			if a.memoryReload.capacity != 940<<20 || a.memoryReload.reason != "insufficient_ram" {
				t.Fatalf("high-only capacity not used: %+v", a.memoryReload)
			}
			a.reloadAfter = time.Time{}
			a.reloadMemory().probe = func() hostinfo.ReloadMemory {
				return hostinfo.ReloadMemory{Total: 8 << 30, Available: 256 << 20, Complete: true}
			}
			if err := a.applyPlan(context.Background(), next); err != nil || a.desired.Revision != 8 {
				t.Fatalf("removed high budget did not recover: %v", err)
			}
		})
	}
}

func TestReloadMemoryDiagnosticsAndJitter(t *testing.T) {
	a, _ := healthyMemoryAgent(t)
	state := a.reloadMemory()
	state.capacity, state.capacityKnown = 940<<20, true
	state.probe = func() hostinfo.ReloadMemory { return hostinfo.ReloadMemory{Total: 8 << 30} }
	var logs bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	plan := configir.Bootstrap(81)
	plan.Revision = 8
	if err := a.guardReloadMemory(plan, "precheck", false); !errors.Is(err, errReloadDeferred) || state.reason != "metrics_unavailable" {
		t.Fatalf("partial metrics lost cached low capacity: %v", err)
	}
	state.since = time.Now().Add(-reloadMemoryLongWait)
	state.logged = time.Time{}
	a.plan.Sites = []configir.Site{{Certificate: ptrCertificate(testCertificate(t, "private.test"))}}
	a.plan.TicketKeys, plan.TicketKeys = []string{"private-old"}, []string{"private-new"}
	a.reportReloadMemoryDeferred(plan, time.Now())
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(a.message, "ticket rotation") || !strings.Contains(a.message, "certificate expires") {
		t.Fatal("long deferral or security deadline was silent")
	}
	if strings.Contains(logs.String(), "private") || strings.Contains(a.message, "private") {
		t.Fatal("memory diagnostics leaked configuration data")
	}
	length := logs.Len()
	for range 100 {
		a.reportReloadMemoryDeferred(plan, time.Now())
	}
	if logs.Len() != length {
		t.Fatal("diagnostics were not rate limited")
	}
	a.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	for i := range 1000 {
		state.observe(time.Now(), uint64(i), "precheck", testReloadMemory(200<<20))
	}
	recent := state.recent()
	if len(recent) != 32 || recent[0].Revision != 968 || recent[31].Revision != 999 {
		t.Fatal("history is not a bounded chronological ring")
	}
	state.probe = func() hostinfo.ReloadMemory { return testReloadMemory(0) }
	delays := map[time.Duration]bool{}
	for range 20 {
		before := time.Now()
		if err := a.guardReloadMemory(plan, "precheck", false); !errors.Is(err, errReloadDeferred) {
			t.Fatal(err)
		}
		delay := a.reloadAfter.Sub(before)
		if delay < a.cfg.ReloadMinInterval || delay > 5*time.Minute+time.Second {
			t.Fatalf("retry delay out of bounds: %s", delay)
		}
		delays[delay.Truncate(time.Second)] = true
	}
	if len(delays) < 2 {
		t.Fatal("retry delays have no jitter")
	}
}

func ptrCertificate(cert configir.Certificate) *configir.Certificate { return &cert }

func TestReloadMemoryDeferredKeepsBackupLKGSecrets(t *testing.T) {
	a, _ := healthyMemoryAgent(t)
	configs := make([]*nodev1.NodeConfig, 3)
	for i, id := range []string{"one", "two", "candidate"} {
		cfg := &nodev1.NodeConfig{
			Revision:                 uint64(i + 1),
			Certificates:             []*nodev1.CertificateRef{{Id: id, Sha256Fingerprint: id}},
			OriginClientCertificates: []*nodev1.CertificateRef{{Id: id, Sha256Fingerprint: id}},
			ChallengeKeys:            []*nodev1.ChallengeKeyRef{{Id: id}},
			SessionTicketKeys:        []*nodev1.SessionTicketKeyRef{{Id: id}},
			Sites: []*nodev1.Site{{OriginPool: &nodev1.OriginPool{Origins: []*nodev1.Origin{{
				S3: &nodev1.S3Auth{CredentialId: id},
			}}}}},
		}
		cfg.ContentHash, _ = configir.ContentHash(cfg)
		configs[i] = cfg
		a.certificates[id+"/"+id] = configir.Certificate{}
		a.originClientCerts[id+"/"+id] = configir.Certificate{}
		a.creds[id] = configir.Credential{Version: 1, AccessKey: id, SecretKey: id}
		a.challengeKeys[id] = bytes.Repeat([]byte{byte(i)}, 32)
		a.ticketKeys[id] = bytes.Repeat([]byte{byte(i)}, ticketKeySize)
	}
	for _, cfg := range configs[:2] {
		if err := a.lkg.Save(cfg); err != nil {
			t.Fatal(err)
		}
	}
	a.applied = configs[1]
	candidate := &nodev1.NodeConfig{Revision: 3, Listeners: []*nodev1.Listener{{
		Port: 81, Protocol: nodev1.ListenerProtocol_LISTENER_PROTOCOL_HTTP,
	}}}
	candidate.ContentHash, _ = configir.ContentHash(candidate)
	ConfigureReloadMemoryForTest(a, func() hostinfo.ReloadMemory { return testReloadMemory(0) }, false)
	a.consider(context.Background(), candidate)
	if a.memoryReload.since.IsZero() || a.appliedRevision() != 2 {
		t.Fatalf("fixture did not defer candidate: %s", a.message)
	}
	if err := os.WriteFile(filepath.Join(a.lkg.Dir, configstore.CurrentFile), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, name, err := a.lkg.Load()
	if err != nil || name != configstore.PreviousFile || cfg.GetRevision() != 1 {
		t.Fatalf("backup LKG unavailable: %v", err)
	}
	restarted := restartTierAgent(t, a)
	restarted.loadCertificates()
	restarted.loadCredentials()
	restarted.loadChallengeKeys()
	restarted.loadSessionTicketKeys()
	restarted.loadOriginClientCertificates()
	for _, id := range []string{"one", "two", "candidate"} {
		_, cert := restarted.certificates[id+"/"+id]
		_, origin := restarted.originClientCerts[id+"/"+id]
		_, credential := restarted.creds[id]
		_, challenge := restarted.challengeKeys[id]
		_, ticket := restarted.ticketKeys[id]
		want := id != "candidate"
		if cert != want || origin != want || credential != want || challenge != want || ticket != want {
			t.Fatalf("secret retention for %s: cert=%t origin=%t credential=%t challenge=%t ticket=%t",
				id, cert, origin, credential, challenge, ticket)
		}
	}
}

func TestReloadMemoryCredentialsPersistForRestart(t *testing.T) {
	a, _ := healthyMemoryAgent(t)
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := map[string]configir.Credential{"origin": {Version: 1, AccessKey: "old-access", SecretKey: "old-secret"}}
	a.creds = map[string]configir.Credential{"origin": {Version: 2, AccessKey: "new-access", SecretKey: "new-secret"}}
	if err := a.restoreReloadCredentials(previous); err != nil {
		t.Fatal(err)
	}
	restarted := &Agent{cfg: a.cfg, creds: map[string]configir.Credential{}}
	restarted.loadCredentials()
	if !maps.Equal(restarted.creds, previous) {
		t.Fatal("restart lost LKG credentials")
	}
	if info, err := os.Stat(a.credentialsPath()); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("credential permissions changed")
	}
}

func TestReloadMemoryDeferredKeepsOnlyLatestCandidateTickets(t *testing.T) {
	a, _ := healthyMemoryAgent(t)
	previous := &nodev1.NodeConfig{
		Revision:          1,
		SessionTicketKeys: []*nodev1.SessionTicketKeyRef{{Id: "lkg"}},
	}
	previous.ContentHash, _ = configir.ContentHash(previous)
	if err := a.lkg.Save(previous); err != nil {
		t.Fatal(err)
	}
	a.ticketKeys = map[string][]byte{"lkg": bytes.Repeat([]byte{1}, ticketKeySize)}
	for i := range 32 {
		id := fmt.Sprintf("candidate-%d", i)
		a.ticketKeys[id] = bytes.Repeat([]byte{2}, ticketKeySize)
		candidate := &nodev1.NodeConfig{
			Revision:          uint64(i + 2),
			SessionTicketKeys: []*nodev1.SessionTicketKeyRef{{Id: id}},
		}
		if err := a.pruneDeferredCredentials(previous, candidate); err != nil {
			t.Fatal(err)
		}
		if len(a.ticketKeys) != 2 || a.ticketKeys["lkg"] == nil || a.ticketKeys[id] == nil {
			t.Fatalf("deferred revision %d lost current keys or retained obsolete candidates", candidate.Revision)
		}
	}
	restarted := restartTierAgent(t, a)
	restarted.loadSessionTicketKeys()
	if len(restarted.ticketKeys) != 2 || restarted.ticketKeys["lkg"] == nil ||
		restarted.ticketKeys["candidate-31"] == nil {
		t.Fatal("restart lost LKG or latest candidate ticket keys")
	}
}
