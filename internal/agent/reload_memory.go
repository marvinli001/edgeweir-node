package agent

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/configstore"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/hostinfo"
	"github.com/marvinli001/edgeweir-node/internal/render"
	"google.golang.org/protobuf/proto"
)

// Three synthetic real-agent runs observed precheck increments of 33.3-48.0
// MiB and post-precheck HUP increments of 92.4-129.8 MiB. The 75 ms maximum
// sampling gap makes peaks lower bounds. Larger WAF and sustained-pressure
// acceptance remain pending. Precheck exits before HUP, so increments stay separate.
const (
	reloadMemoryCeiling      = 1 << 30
	reloadMemoryReserve      = 64 << 20
	reloadMemoryTest         = 96 << 20
	reloadMemoryHUP          = 160 << 20
	reloadMemoryBudgetSource = "synthetic_real_agent_3_runs_partial_75ms_lower_bound"
	reloadMemoryLogEvery     = time.Minute
	reloadMemoryLongWait     = 5 * time.Minute
)

type reloadMemorySample struct {
	At       time.Time
	Revision uint64
	Phase    string
	Memory   hostinfo.ReloadMemory
}

// Access is serialized by activationMu, including test probe overrides.
type reloadMemoryState struct {
	probe         func() hostinfo.ReloadMemory
	capacity      uint64
	capacityKnown bool
	since, logged time.Time
	sampledAt     time.Time
	backoff       time.Duration
	revision      uint64
	phase, reason string
	samples       [32]reloadMemorySample
	next, count   int
	before        []reloadMemorySample
}

func (a *Agent) reloadMemory() *reloadMemoryState {
	if a.memoryReload.probe == nil {
		a.memoryReload.probe = hostinfo.ReadReloadMemory
	}
	return &a.memoryReload
}

func (a *Agent) restoreReloadCredentials(previous map[string]configir.Credential) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if maps.Equal(a.creds, previous) {
		return nil
	}
	// S3 credentials can replace a version under the same ID. Certificate
	// fingerprints and key IDs remain immutable and are pruned separately.
	a.creds = previous
	if err := a.saveCredentialsLocked(); err != nil {
		return fmt.Errorf("persist deferred reload's last-known-good credentials: %w", err)
	}
	return nil
}

func (a *Agent) pruneDeferredCredentials(previous, candidate *nodev1.NodeConfig) error {
	// A deferred candidate never rotates the on-disk current/previous pair.
	// Retain its immutable material so retries do not fetch the same keys again.
	keep := &nodev1.NodeConfig{}
	configs := []*nodev1.NodeConfig{previous, candidate}
	for _, name := range []string{configstore.CurrentFile, configstore.PreviousFile} {
		raw, err := os.ReadFile(filepath.Join(a.lkg.Dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read persisted LKG references: %w", err)
		}
		cfg := &nodev1.NodeConfig{}
		if err := proto.Unmarshal(raw, cfg); err != nil {
			return errors.New("cannot decode persisted LKG references")
		}
		if err := configir.VerifyHash(cfg); err != nil {
			return errors.New("cannot verify persisted LKG references")
		}
		configs = append(configs, cfg)
	}
	for _, cfg := range configs {
		keep.Certificates = append(keep.Certificates, cfg.GetCertificates()...)
		keep.Sites = append(keep.Sites, cfg.GetSites()...)
		keep.ChallengeKeys = append(keep.ChallengeKeys, cfg.GetChallengeKeys()...)
		keep.SessionTicketKeys = append(keep.SessionTicketKeys, cfg.GetSessionTicketKeys()...)
		keep.OriginClientCertificates = append(keep.OriginClientCertificates, cfg.GetOriginClientCertificates()...)
	}
	a.pruneSecrets(keep, nil)
	a.pruneChallengeKeys(keep, nil)
	a.pruneSessionTicketKeys(keep, nil)
	a.pruneOriginClientCertificates(keep, nil)
	return nil
}

func (a *Agent) cleanReloadCandidate(previous *configir.Plan) {
	if previous == nil {
		return
	}
	a.removeStaleTicketKeyFiles(previous)
	a.removeStaleOriginTLSFiles(previous)
	keep, _, err := render.ModSecurityConf(a.cfg.Render, previous)
	if err != nil {
		a.log.Warn("cannot prepare last-known-good WAF files during candidate cleanup", "err", err)
		return
	}
	a.removeStaleModSecurityConfs(keep)
}

func (s *reloadMemoryState) clear() {
	s.since, s.logged = time.Time{}, time.Time{}
	s.backoff, s.revision = 0, 0
	s.phase, s.reason = "", ""
	s.before = nil
}

func (s *reloadMemoryState) observe(now time.Time, revision uint64, phase string, memory hostinfo.ReloadMemory) {
	s.samples[s.next] = reloadMemorySample{now, revision, phase, memory}
	s.next = (s.next + 1) % len(s.samples)
	s.count = min(s.count+1, len(s.samples))
}

func (s *reloadMemoryState) recent() []reloadMemorySample {
	result := make([]reloadMemorySample, 0, s.count)
	for i := range s.count {
		result = append(result, s.samples[(s.next-s.count+i+len(s.samples))%len(s.samples)])
	}
	return result
}

func (a *Agent) sampleReloadMemory(now time.Time) {
	if !a.activationMu.TryLock() {
		return
	}
	defer a.activationMu.Unlock()
	state := a.reloadMemory()
	if !state.sampledAt.IsZero() && now.Sub(state.sampledAt) < time.Minute {
		return
	}
	state.sampledAt = now
	a.mu.Lock()
	revision := a.applied.GetRevision()
	a.mu.Unlock()
	memory := state.probe()
	state.observe(now, revision, "periodic", memory)
	if reason := reloadMemoryReason(memory, "activate"); reason != "" &&
		(state.logged.IsZero() || now.Sub(state.logged) >= reloadMemoryLogEvery) {
		state.logged = now
		a.log.Warn("periodic RAM pressure sample",
			"revision", revision, "phase", "periodic", "reason", reason,
			"budget_source", reloadMemoryBudgetSource, "samples", state.recent(),
			"process_memory", a.reloadProcessMemory())
	}
}

func (a *Agent) reloadProcessMemory() []hostinfo.ProcessMemory {
	masterPID := 0
	if engine, ok := a.engine.(interface{ ProcessID() int }); ok {
		masterPID = engine.ProcessID()
	}
	return hostinfo.ReadProcessMemory(masterPID, a.cfg.SupervisorSocket != "")
}

func reloadMemoryReason(memory hostinfo.ReloadMemory, phase string) string {
	if !memory.Complete {
		return "metrics_unavailable"
	}
	// PSI thresholds are conservative provisional admission policy.
	if memory.SomeAvg10 >= 10 || memory.FullAvg10 >= 1 {
		return "memory_pressure"
	}
	increment := uint64(reloadMemoryTest)
	if phase == "activate" {
		increment = reloadMemoryHUP
	}
	if memory.Available < reloadMemoryReserve+increment {
		return "insufficient_ram"
	}
	return ""
}

func (a *Agent) guardReloadMemory(plan *configir.Plan, phase string, restoring bool) error {
	a.mu.Lock()
	healthy := a.dpHealthy && a.applied != nil && a.plan != nil && len(a.conf) > 0
	a.mu.Unlock()
	if restoring || !healthy || !a.engine.Running() {
		return nil
	}
	state := a.reloadMemory()
	memory := state.probe()
	capacity := memory.Total
	if memory.HighLimited {
		capacity = min(capacity, memory.CgroupHigh)
	}
	known := memory.Total > 0 || memory.Limited || memory.HighLimited
	if known && (memory.Complete || !state.capacityKnown || capacity < state.capacity) {
		state.capacity = capacity
		state.capacityKnown = true
	} else if !state.capacityKnown {
		state.capacity = hostinfo.EffectiveMemory()
		state.capacityKnown = state.capacity > 0
	}
	now := time.Now()
	state.observe(now, plan.Revision, phase, memory)
	if !state.capacityKnown || state.capacity >= reloadMemoryCeiling {
		return nil
	}
	reason := reloadMemoryReason(memory, phase)
	if reason == "" {
		return nil
	}
	if state.since.IsZero() {
		state.since = now
		recent := state.recent()
		state.before = slices.Clone(recent[max(0, len(recent)-8):])
	}
	state.phase, state.reason = phase, reason
	initial := max(30*time.Second, 2*a.cfg.ReloadMinInterval)
	state.backoff = min(max(5*time.Minute, a.cfg.ReloadMinInterval), max(initial, 2*state.backoff))
	delay := max(a.cfg.ReloadMinInterval, state.backoff/2+rand.N(state.backoff/2+1))
	a.reloadAfter = now.Add(delay)
	a.scheduleReloadRetry()
	a.reportReloadMemoryDeferred(plan, now)
	return fmt.Errorf("%w: %s at %s", errReloadDeferred, reason, phase)
}

func (a *Agent) reportReloadMemoryDeferred(plan *configir.Plan, now time.Time) {
	state := a.reloadMemory()
	if state.since.IsZero() {
		return
	}
	changed := state.revision != plan.Revision
	state.revision = plan.Revision
	a.mu.Lock()
	previous := a.plan
	a.mu.Unlock()
	ticketsPending := previous != nil && !slices.Equal(previous.TicketKeys, plan.TicketKeys)
	expiryNear := reloadCertificateExpiryNear(previous, now)
	message := fmt.Sprintf("revision %d not applied. RAM guard deferred %s (%s). Retry latest revision after %s. Memory budgets use synthetic fixture observations. Larger WAF and sustained-pressure acceptance remain pending.",
		plan.Revision, state.phase, state.reason, a.reloadAfter.UTC().Format(time.RFC3339))
	if ticketsPending {
		message += " TLS ticket rotation is pending."
	}
	if expiryNear {
		message += " An active certificate expires within one hour or has expired."
	}
	a.mu.Lock()
	changed = changed || a.message != message
	a.state = nodev1.ApplyState_APPLY_STATE_FAILED
	a.message = message
	a.mu.Unlock()
	if changed {
		a.triggerReport()
	}
	if !state.logged.IsZero() && now.Sub(state.logged) < reloadMemoryLogEvery {
		return
	}
	state.logged = now
	level := slog.LevelWarn
	if now.Sub(state.since) >= reloadMemoryLongWait {
		level = slog.LevelError
	}
	a.log.Log(nil, level, "nginx reload deferred by RAM guard",
		"revision", plan.Revision, "phase", state.phase, "reason", state.reason,
		"blocked_seconds", int64(now.Sub(state.since).Seconds()), "retry_at", a.reloadAfter,
		"budget_source", reloadMemoryBudgetSource, "reserve_bytes", reloadMemoryReserve,
		"observed_precheck_increment_min_mib", 33.3, "observed_precheck_increment_max_mib", 48.0,
		"observed_hup_increment_min_mib", 92.4, "observed_hup_increment_max_mib", 129.8,
		"sampling_max_gap_ms", 75, "large_waf_acceptance", "pending",
		"precheck_increment_bytes", reloadMemoryTest, "hup_increment_bytes", reloadMemoryHUP,
		"ticket_rotation_pending", ticketsPending, "certificate_expiry_near", expiryNear,
		"before_deferral", state.before,
		"samples", state.recent(), "process_memory", a.reloadProcessMemory())
}

func reloadCertificateExpiryNear(plan *configir.Plan, now time.Time) bool {
	if plan == nil {
		return false
	}
	for _, site := range plan.Sites {
		if site.Certificate != nil && reloadCertificateNear(*site.Certificate, now) {
			return true
		}
		for _, cert := range site.Certificates {
			if reloadCertificateNear(cert, now) {
				return true
			}
		}
	}
	for _, app := range plan.L4Apps {
		if app.Certificate != nil && reloadCertificateNear(*app.Certificate, now) {
			return true
		}
	}
	return false
}

func reloadCertificateNear(material configir.Certificate, now time.Time) bool {
	block, _ := pem.Decode([]byte(material.ChainPEM))
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	return err == nil && !cert.NotAfter.After(now.Add(time.Hour))
}
