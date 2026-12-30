package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"connectrpc.com/connect"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/nodelog"
	"github.com/marvinli001/edgeweir-node/internal/render"
	"github.com/marvinli001/edgeweir-node/internal/retry"
)

// permanentError marks failures that will recur for the same configuration
// (hash mismatch, validation, nginx -t); such revisions are not retried
// until a new revision appears or rejectRetryAfter has passed. Timeouts and
// cancellations of the agent's own (the apply's budget, a shutdown) never
// are: they say nothing about the configuration.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

const rejectRetryAfter = 5 * time.Minute

var errReloadDeferred = errors.New("waiting for the previous nginx reload to settle")

// permanentUnless wraps err as permanent unless ctx ended (deadline or
// cancellation): then the step was cut short and is retried.
func permanentUnless(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w (interrupted: %w)", err, ctx.Err())
	}
	return &permanentError{err}
}

// applyTimeout bounds one apply: the console RPCs for credentials,
// challenge keys, session ticket keys and certificates, `nginx -t`, the
// reload and the pushes, each within its own timeout. It starts after the
// configuration was fetched.
func (a *Agent) applyTimeout() time.Duration {
	return 4*a.cfg.RPCTimeout + a.cfg.TestTimeout + a.cfg.ReloadTimeout + 4*a.cfg.PushTimeout + 30*time.Second
}

// applyPlan makes the data plane serve plan:
//   - render nginx.conf; if it changed (structural change: listeners, cache
//     zones, resolver) or the engine is not running: write it next to the
//     live file, `openresty -t`, install it and reload;
//   - push the site table through the control socket (hot update, no reload).
func (a *Agent) applyPlan(ctx context.Context, plan *configir.Plan) error {
	a.activationMu.Lock()
	defer a.activationMu.Unlock()
	return a.applyPlanLocked(ctx, plan, false)
}

func (a *Agent) applyPlanLocked(ctx context.Context, plan *configir.Plan, restoring bool) (resultErr error) {
	needsBootstrap := false
	for _, listener := range plan.Listeners {
		needsBootstrap = needsBootstrap || listener.TLS
	}
	for _, app := range plan.L4Apps {
		needsBootstrap = needsBootstrap || app.TLS()
	}
	if needsBootstrap {
		if err := a.ensureBootstrapCertificate(); err != nil {
			return err
		}
	}
	// The private tier socket and public listener both use the node identity.
	if err := a.prepareTier(plan); err != nil {
		return err
	}
	params := a.cfg.Render
	params.GeoIPServed = len(a.geoFeatures) > 0
	conf, err := render.Render(params, plan)
	if err != nil {
		return &permanentError{err}
	}
	a.mu.Lock()
	current := a.conf
	previousPlan := a.plan
	previousTable := a.desired
	previousL4 := a.desiredL4
	healthyLKG := a.dpHealthy && a.applied != nil && previousPlan != nil && len(current) > 0
	a.mu.Unlock()
	running := a.engine.Running()
	structural := !bytes.Equal(conf, current) || !running
	confirmedLate := false
	if running && a.reloadBackoff > 0 {
		// The file on disk was restored, but a worker may have loaded the
		// candidate in the meantime. Never push a table to the wrong listeners.
		sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := a.dp.Status(sctx)
		cancel()
		confirmedLate = err == nil && st.ConfID == render.ConfID(conf)
		structural = structural || !confirmedLate
	}
	memoryRecovery := !a.memoryReload.since.IsZero() && !healthyLKG && a.reloadBackoff == 0
	if structural && running && !confirmedLate && !restoring && !memoryRecovery && time.Now().Before(a.reloadAfter) {
		a.reportReloadMemoryDeferred(plan, time.Now())
		a.scheduleReloadRetry()
		return errReloadDeferred
	}
	if structural && !confirmedLate {
		if err := a.guardReloadMemory(plan, "precheck", restoring); err != nil {
			return err
		}
	}
	defer func() {
		if errors.Is(resultErr, errReloadDeferred) {
			a.cleanReloadCandidate(previousPlan)
		}
	}()
	// The session ticket key files nginx.conf names, before `openresty -t`.
	if err := a.writeTicketKeyFiles(plan); err != nil {
		return err
	}
	// The Origin CA (named in nginx.conf) and the sites' origin client
	// certificates, before `openresty -t` and the site table.
	if err := a.writeOriginTLSFiles(plan); err != nil {
		return err
	}
	modsecConf, err := a.installModSecurityConf(plan)
	if err != nil {
		return err
	}
	for _, z := range plan.CacheZones {
		dir := filepath.Join(a.cfg.Render.CacheDir, z.Name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create cache dir: %w", err)
		}
		if err := chownToUser(a.cfg.Render.User, dir); err != nil {
			return err
		}
	}

	touched := false
	defer func() {
		if resultErr == nil || !touched {
			return
		}
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.ReloadTimeout+a.cfg.PushTimeout+5*time.Second)
		defer cancel()
		var restoreErr error
		if current != nil && !bytes.Equal(current, conf) {
			restoreErr = fsutil.WriteFileAtomic(a.cfg.ConfPath, current, 0o644)
			if restoreErr == nil {
				restoreErr = a.reload(recovery, current)
			}
		}
		if previousTable != nil {
			restoreErr = errors.Join(restoreErr, a.pushWithRetry(recovery, previousTable))
		}
		if previousL4 != nil {
			restoreErr = errors.Join(restoreErr, a.pushL4WithRetry(recovery, previousL4))
		}
		if restoreErr != nil {
			a.setDataPlaneHealthy(false)
			resultErr = errors.Join(resultErr, fmt.Errorf("restore previous data plane: %w", restoreErr))
		}
	}()
	if structural && confirmedLate {
		if err := fsutil.WriteFileAtomic(a.cfg.ConfPath, conf, 0o644); err != nil {
			return err
		}
		a.reloadConfirmed()
		a.log.Info("nginx confirmed the previous reload late", "revision", plan.Revision)
	} else if structural {
		owned := previousPlan
		if !running {
			owned = nil
		}
		if owned == nil && running && len(plan.Extensions) > 0 {
			// nginx can outlive the agent. Only a matching live configuration
			// proves that the cached plan's sockets are already controlled.
			sctx, cancel := context.WithTimeout(ctx, a.cfg.PushTimeout)
			status, err := a.dp.Status(sctx)
			cancel()
			if err == nil && status.ConfID == render.ConfID(conf) {
				owned = plan
			}
		}
		if err := preflightExtensionListeners(ctx, plan, owned); err != nil {
			return permanentUnless(ctx, err)
		}
		next := a.cfg.ConfPath + ".next"
		if err := fsutil.WriteFileAtomic(next, conf, 0o644); err != nil {
			return err
		}
		defer os.Remove(next)
		tctx, cancel := context.WithTimeout(ctx, a.cfg.TestTimeout)
		err := a.engine.Test(tctx, next)
		if err != nil {
			err = permanentUnless(tctx, err)
		}
		cancel()
		if err != nil {
			return err
		}
		if err := a.guardReloadMemory(plan, "activate", restoring); err != nil {
			return err
		}
		if err := fsutil.Rename(next, a.cfg.ConfPath); err != nil {
			return err
		}
		if err = a.reload(ctx, conf); err != nil {
			// No table was pushed. Restore the file for a restart, but do
			// not stack another HUP on an unconfirmed reload.
			if current != nil {
				if rerr := fsutil.WriteFileAtomic(a.cfg.ConfPath, current, 0o644); rerr != nil {
					return errors.Join(err, fmt.Errorf("restore nginx.conf: %w", rerr))
				}
			}
			return err
		}
		if !running {
			// Starting a master leaves no old generation to drain.
			a.reloadAfter = time.Time{}
		}
		a.log.Info("nginx configuration installed and reloaded",
			"listeners", len(plan.Listeners), "cache_zones", len(plan.CacheZones), "conf", a.cfg.ConfPath)
	}

	// Purge markers go in before sites: a data plane that just (re)started
	// must never serve a purged object. A failure never blocks the sites
	// (see syncPurge for the site-level fallback).
	a.recoverLostPurge(plan)
	if err := a.syncPurgeWithRetry(ctx); err != nil {
		a.log.Warn("cannot install purge markers before the site table; retrying in the background", "err", err)
	}
	// Keys go in before the sites that need them; the data plane check
	// retries a failure.
	a.pushChallengeKeysWithRetry(ctx, plan)
	table := a.siteTable(plan)
	for _, e := range plan.Extensions {
		if e.Scope == "node" {
			table.Extensions.ConfID = render.ConfID(conf)
			if e.SecretVersion > 0 {
				if table.Extensions.NodeSecrets == nil {
					table.Extensions.NodeSecrets = map[string]uint32{}
				}
				table.Extensions.NodeSecrets[e.ID] = e.SecretVersion
			}
		}
	}
	touched = true
	if err := a.pushWithRetry(ctx, table); err != nil {
		return err
	}
	// Layer-4 applications go to the stream subsystem, which nginx.conf
	// has only while there are some (the reload above created it).
	l4 := dataplane.L4FromPlan(plan)
	if l4 != nil {
		l4.NoCountryDB = !slices.Contains(a.geoFeatures, "geoip-country-v1")
	}
	staged, err := a.stageL4Gateway(l4)
	if err != nil {
		return fmt.Errorf("stage layer-4 relay: %w", err)
	}
	if l4 != nil {
		if err := a.pushL4WithRetry(ctx, l4); err != nil {
			staged(false)
			return err
		}
	}
	staged(true)
	a.mu.Lock()
	a.conf = conf
	a.tierRefresh = false
	a.desired = table
	a.desiredL4 = l4
	a.plan = plan
	a.mu.Unlock()
	if structural {
		a.removeStaleModSecurityConfs(modsecConf)
	}
	if t := plan.Tier; t != nil {
		pruneTierFiles(filepath.Dir(t.CertPath), t.CertPath, t.KeyPath, t.CAPath)
	}
	a.removeStaleTicketKeyFiles(plan)
	a.removeStaleOriginTLSFiles(plan)
	a.removeStaleExtensions(plan, previousPlan)
	a.wakeExtensions()
	// Checks of the plan start (or stop); the marks' lifetime follows
	// their intervals.
	a.health.Update(plan)
	a.triggerActiveHealth()
	if structural {
		a.reloadMemory().clear()
	}
	a.challengePushMu.Lock()
	noPool := a.captchaID == ""
	a.challengePushMu.Unlock()
	if len(plan.ChallengeKeys) > 0 && noPool {
		a.triggerCaptchas()
	}
	return nil
}

// All reload state is serialized with activationMu. Retry by fetching the
// latest revision, so queued changes collapse into one structural update.
func (a *Agent) scheduleReloadRetry() {
	if a.reloadTimer != nil {
		a.reloadTimer.Stop()
	}
	a.reloadTimer = time.AfterFunc(time.Until(a.reloadAfter), a.triggerSync)
}

func (a *Agent) reloadConfirmed() {
	if a.reloadTimer != nil {
		a.reloadTimer.Stop()
	}
	a.reloadBackoff = 0
	a.reloadAfter = time.Now().Add(a.cfg.ReloadMinInterval)
}

func (a *Agent) reload(ctx context.Context, conf []byte) error {
	err := a.engine.Reload(ctx)
	if err == nil {
		err = a.waitForConf(ctx, render.ConfID(conf))
	}
	if err != nil {
		const limit = 5 * time.Minute
		initial := 4 * min(a.cfg.ReloadTimeout, limit/4)
		a.reloadBackoff = max(a.cfg.ReloadMinInterval, initial, min(limit, 2*a.reloadBackoff))
		a.reloadAfter = time.Now().Add(a.reloadBackoff)
		a.scheduleReloadRetry()
		return fmt.Errorf("%w (reload backoff %s)", err, a.reloadBackoff)
	}
	a.reloadConfirmed()
	return nil
}

// waitForConf waits until the data plane's workers run the configuration
// with id want. A HUP (or `-s reload`) only asks nginx to reload: when the
// new file cannot be applied (e.g. a port is taken) nginx logs the error
// and keeps the old workers, so success is only known once a worker
// reports the new id.
func (a *Agent) waitForConf(ctx context.Context, want string) error {
	deadline := time.Now().Add(a.cfg.ReloadTimeout)
	var last string
	for {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := a.dp.Status(cctx)
		cancel()
		if err == nil {
			if st.ConfID == want {
				return nil
			}
			last = st.ConfID
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("nginx did not come up with the new configuration within %s: %w", a.cfg.ReloadTimeout, err)
			}
			return fmt.Errorf("nginx did not load the new configuration within %s (still running %q); see the nginx log", a.cfg.ReloadTimeout, last)
		}
		if !sleepCtx(ctx, 100*time.Millisecond) {
			return ctx.Err()
		}
	}
}

// A late HUP may have changed listeners even while the console is offline
// or the next revision fails validation. Only compensate an observed
// mismatch after the cooldown, never a missing status response.
func (a *Agent) reconcileReload(ctx context.Context, desired *dataplane.SiteTable, live string) bool {
	if !a.activationMu.TryLock() {
		return false
	}
	defer a.activationMu.Unlock()
	if a.desired != desired {
		return false
	}
	if a.reloadBackoff == 0 || live == render.ConfID(a.conf) {
		return true
	}
	a.setDataPlaneHealthy(false)
	if live != "" && !time.Now().Before(a.reloadAfter) {
		if err := writeIfChanged(a.cfg.ConfPath, a.conf, 0o644); err != nil {
			a.log.Error("cannot restore nginx.conf", "err", err)
		} else if err := a.reload(ctx, a.conf); err != nil {
			a.log.Warn("cannot restore nginx after a late reload", "err", err)
		}
	}
	return false
}

// push installs table in the data plane (serialized).
func (a *Agent) push(ctx context.Context, table *dataplane.SiteTable) error {
	a.pushMu.Lock()
	defer a.pushMu.Unlock()
	return a.pushLocked(ctx, table)
}

// pushDesired installs the current desired table. Reading it under pushMu
// guarantees a concurrent apply cannot be overwritten by an older table.
func (a *Agent) pushDesired(ctx context.Context) error {
	a.activationMu.Lock()
	defer a.activationMu.Unlock()
	a.pushMu.Lock()
	defer a.pushMu.Unlock()
	a.mu.Lock()
	table := a.desired
	a.mu.Unlock()
	if table == nil {
		return nil
	}
	return a.pushLocked(ctx, table)
}

func (a *Agent) pushLocked(ctx context.Context, table *dataplane.SiteTable) error {
	st, err := a.dp.PutSites(ctx, table)
	if err != nil {
		return err
	}
	a.setDataPlaneHealthy(true)
	a.log.Info("site table pushed to data plane", "revision", table.Revision,
		"sites", st.SiteCount, "table_version", st.Version)
	return nil
}

// pushWithRetry pushes the site table, retrying while nginx starts (see
// retryWrite).
func (a *Agent) pushWithRetry(ctx context.Context, table *dataplane.SiteTable) error {
	err := a.retryWrite(ctx, 10*time.Second, func(ctx context.Context) error { return a.push(ctx, table) })
	return a.tablePushError(ctx, err, "site table",
		fmt.Sprintf("site store (--sites-dict-mb %d)", a.cfg.Render.WithDefaults().SitesDictMB))
}

// retryWrite runs a data plane write until it succeeds, the data plane
// refuses it for good (see refused), PushTimeout has passed or ctx ends
// (nginx may still be starting): the pause starts at 100ms and doubles up
// to 2s. attempt bounds each write (0: the write sets its own timeouts).
// When ctx ends while it waits, it returns ctx.Err() itself.
func (a *Agent) retryWrite(ctx context.Context, attempt time.Duration, write func(context.Context) error) error {
	p := retry.Policy{Budget: a.cfg.PushTimeout, Delay: 100 * time.Millisecond, MaxDelay: 2 * time.Second, Attempt: attempt}
	return retry.Do(ctx, p, func(ctx context.Context) error {
		err := write(ctx)
		if refused(err) {
			return retry.Permanent(err)
		}
		return err
	})
}

// refused reports whether the data plane refused a write that would fail
// the same way again: an invalid document (400), one too large to send
// (413) or one its store cannot hold (507).
func refused(err error) bool {
	var apiErr *dataplane.APIError
	return errors.As(err, &apiErr) && (apiErr.Status == 400 || apiErr.Status == 413 || apiErr.Status == 507)
}

// tablePushError is the apply's error for a failed push of a table (what)
// to a data plane store: a table the data plane refused or cannot hold is
// a permanent failure of the revision; one that kept failing until the
// budget ran out leaves the data plane unhealthy.
func (a *Agent) tablePushError(ctx context.Context, err error, what, store string) error {
	var apiErr *dataplane.APIError
	switch {
	case err == nil || err == ctx.Err():
		return err
	case retry.IsPermanent(err) && errors.As(err, &apiErr) && apiErr.Status == 507:
		// It will not fit on a retry either.
		return &permanentError{fmt.Errorf("the %s does not fit the data plane's %s: %w", what, store, err)}
	case retry.IsPermanent(err):
		return &permanentError{fmt.Errorf("data plane rejected the %s: %w", what, err)}
	}
	a.setDataPlaneHealthy(false)
	return fmt.Errorf("push %s: %w", what, err)
}

// pushL4 installs the layer-4 table (serialized with the site table).
func (a *Agent) pushL4(ctx context.Context, t *dataplane.L4Table) error {
	a.pushMu.Lock()
	defer a.pushMu.Unlock()
	st, err := a.dp.PutL4(ctx, t)
	if err != nil {
		return err
	}
	a.log.Info("layer-4 table pushed to data plane", "revision", t.Revision, "applications", st.Apps, "table_version", st.Version)
	return nil
}

// pushL4WithRetry pushes the layer-4 table, retrying while the stream
// subsystem of a starting nginx comes up (see retryWrite).
func (a *Agent) pushL4WithRetry(ctx context.Context, t *dataplane.L4Table) error {
	err := a.retryWrite(ctx, 10*time.Second, func(ctx context.Context) error { return a.pushL4(ctx, t) })
	return a.tablePushError(ctx, err, "layer-4 table",
		fmt.Sprintf("store (--l4-dict-mb %d)", a.cfg.Render.WithDefaults().L4DictMB))
}

// reconcileL4 pushes the desired layer-4 table again when the stream
// subsystem lost it (nginx restarted); true when it is in sync.
func (a *Agent) reconcileL4(ctx context.Context) bool {
	a.mu.Lock()
	desired := a.desiredL4
	a.mu.Unlock()
	if desired == nil {
		return true
	}
	st, err := a.dp.L4Status(ctx)
	if err != nil {
		a.log.Debug("layer-4 status unavailable", "err", err)
		return false
	}
	if st.InSync(desired) {
		return true
	}
	a.log.Info("layer-4 table out of sync (nginx restarted?), pushing it", "data_plane_revision", st.Revision,
		"data_plane_table_version", st.Version, "revision", desired.Revision)
	// Under the activation lock: a concurrent apply is never overwritten
	// by an older table.
	a.activationMu.Lock()
	defer a.activationMu.Unlock()
	a.mu.Lock()
	desired = a.desiredL4
	a.mu.Unlock()
	if desired == nil {
		return true
	}
	if err := a.pushL4(ctx, desired); err != nil {
		a.log.Warn("cannot push layer-4 table", "err", err)
		return false
	}
	return true
}

func (a *Agent) setDataPlaneHealthy(ok bool) {
	a.mu.Lock()
	changed := a.dpHealthy != ok
	a.dpHealthy = ok
	a.mu.Unlock()
	if changed && a.connectedCh.Load() != nil {
		a.triggerReport()
	}
}

// dataPlaneLoop checks the data plane periodically and whenever the engine
// (re)starts. After an nginx restart the shared dicts are empty (status
// version 0), so the desired table is pushed again.
func (a *Agent) dataPlaneLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.DataPlaneInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.sampleReloadMemory(time.Now())
			a.reconcileDataPlane(ctx)
			a.reconcileBans(ctx)
			a.reconcileChallenge(ctx)
		case <-a.engine.Started():
			// The control socket needs a moment after the master starts.
			for range 20 {
				if a.reconcileDataPlane(ctx) || !sleepCtx(ctx, 250*time.Millisecond) {
					break
				}
			}
			a.reconcileBans(ctx)
			a.reconcileChallenge(ctx)
		}
	}
}

// reconcileDataPlane returns true when the data plane is healthy and in
// sync after the call.
func (a *Agent) reconcileDataPlane(ctx context.Context) bool {
	a.mu.Lock()
	desired := a.desired
	a.mu.Unlock()
	if desired == nil {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := a.dp.Status(cctx)
	if err != nil {
		a.setDataPlaneHealthy(false)
		a.log.Debug("data plane status unavailable", "err", err)
		return false
	}
	if !a.reconcileReload(ctx, desired, st.ConfID) {
		return false
	}
	a.setDataPlaneHealthy(true)
	a.maybePrunePurge(time.Now())
	purgeOK := true
	if st.Purge.ID != a.purgeID() {
		// The site table is pushed even when this fails: sites must never
		// disappear (404) because purge markers could not be installed.
		if err := a.syncPurge(cctx); err != nil {
			a.log.Warn("cannot install purge markers; pushing the site table anyway", "err", err)
			purgeOK = false
		}
	}
	if st.InSync(desired) {
		return a.reconcileL4(cctx) && purgeOK
	}
	a.log.Info("data plane out of sync (nginx restarted?), pushing site table",
		"data_plane_revision", st.Revision, "data_plane_table_version", st.Version, "revision", desired.Revision)
	// A restarted nginx lost the active health marks as well.
	if err := a.pushActiveHealth(cctx); err != nil {
		a.log.Warn("cannot install the active health marks; retrying", "err", err)
		a.triggerActiveHealth()
	}
	if err := a.pushDesired(cctx); err != nil {
		a.log.Warn("cannot push site table", "err", err)
		return false
	}
	l4OK := a.reconcileL4(cctx)
	a.mu.Lock()
	failed := a.state == nodev1.ApplyState_APPLY_STATE_FAILED
	a.mu.Unlock()
	if failed && a.connectedCh.Load() != nil {
		a.triggerSync() // retry the apply that failed while the data plane was down
	}
	return l4OK && purgeOK
}

// syncLoop serializes all fetch-and-apply cycles.
func (a *Agent) syncLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.syncCh:
		}
		fctx, cancel := context.WithTimeout(ctx, 2*a.cfg.RPCTimeout)
		cfg, err := a.fetch(fctx)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				a.logRPCError("GetConfig failed", err)
			}
			continue
		}
		// The apply has a budget of its own: a slow fetch never cuts short
		// `nginx -t`, the reload or the pushes.
		actx, cancel := context.WithTimeout(ctx, a.applyTimeout())
		a.consider(actx, cfg)
		cancel()
	}
}

// fetch retrieves the latest configuration, applying a diff to the local
// LKG when the console sends one. Any diff problem (unknown base, hash
// mismatch) falls back to a full snapshot.
func (a *Agent) fetch(ctx context.Context) (*nodev1.NodeConfig, error) {
	base := a.baseRevision()
	resp, err := a.getConfig(ctx, base)
	if err != nil {
		return nil, err
	}
	switch p := resp.GetPayload().(type) {
	case *nodev1.GetConfigResponse_Snapshot:
		return p.Snapshot, nil
	case *nodev1.GetConfigResponse_Diff:
		applied := a.appliedConfig()
		if base == 0 {
			applied = nil
		}
		cfg, err := configir.ApplyDiff(applied, p.Diff)
		if err == nil {
			return cfg, nil
		}
		a.log.Warn("cannot apply configuration diff; fetching a full snapshot",
			"base_revision", p.Diff.GetBaseRevision(), "revision", p.Diff.GetRevision(), "err", err)
		resp, err = a.getConfig(ctx, 0)
		if err != nil {
			return nil, err
		}
		if s := resp.GetSnapshot(); s != nil {
			return s, nil
		}
		return nil, errors.New("console answered a snapshot request (base_revision=0) without a snapshot")
	default:
		return nil, errors.New("console returned an empty GetConfig response")
	}
}

func (a *Agent) getConfig(ctx context.Context, base uint64) (*nodev1.GetConfigResponse, error) {
	cctx, cancel := context.WithTimeout(ctx, a.cfg.RPCTimeout)
	defer cancel()
	resp, err := a.channel.Client().GetConfig(cctx, connect.NewRequest(&nodev1.GetConfigRequest{
		Revision:     0,
		BaseRevision: base,
	}))
	if err != nil {
		return nil, err
	}
	if err := a.rememberReceipt(resp.Msg); err != nil {
		return nil, err
	}
	a.markConnected()
	return resp.Msg, nil
}

// consider decides whether cfg must be applied.
func (a *Agent) consider(ctx context.Context, cfg *nodev1.NodeConfig) {
	applied := a.appliedConfig()
	sameCluster := applied != nil && a.baseRevision() != 0
	a.mu.Lock()
	tierRestorePending := a.tierRestorePending
	a.mu.Unlock()
	if !tierRestorePending && sameCluster && cfg.GetRevision() == applied.GetRevision() && cfg.GetContentHash() == applied.GetContentHash() {
		a.mu.Lock()
		refresh := a.tierRefresh
		a.mu.Unlock()
		if refresh {
			a.reapplyAfterRenewal(ctx)
		}
		return // up to date
	}
	if sameCluster && cfg.GetRevision() < applied.GetRevision() {
		a.log.Warn("console returned an older revision than the applied one; ignoring",
			"revision", cfg.GetRevision(), "applied_revision", applied.GetRevision())
		return
	}
	key := fmt.Sprintf("%d/%s", cfg.GetRevision(), cfg.GetContentHash())
	a.mu.Lock()
	skip := key == a.rejectedKey && time.Since(a.rejectedAt) < rejectRetryAfter
	a.mu.Unlock()
	if skip {
		return
	}
	if err := configir.VerifyHash(cfg); err != nil {
		a.fail(cfg, key, &permanentError{err})
		return
	}
	a.apply(ctx, cfg, key)
}

func (a *Agent) apply(ctx context.Context, cfg *nodev1.NodeConfig, key string) {
	a.mu.Lock()
	previousPlan, previousConfig := a.plan, a.applied
	previousCredentials := maps.Clone(a.creds)
	a.mu.Unlock()
	a.log.Info("applying configuration", "revision", cfg.GetRevision(), "content_hash", cfg.GetContentHash(), "sites", len(cfg.GetSites()))
	plan, err := configir.Build(cfg, a.buildOptions())
	if err == nil {
		err = configir.CheckGuardTransition(previousPlan, plan)
	}
	if err != nil {
		a.fail(cfg, key, &permanentError{err})
		return
	}
	if err := a.ensureCredentials(ctx, plan); err != nil {
		a.fail(cfg, key, err) // transient: retried with the next sync
		return
	}
	a.attachCredentials(plan)
	if err := a.ensureChallengeKeys(ctx, plan); err != nil {
		a.fail(cfg, key, err) // transient: retried with the next sync
		return
	}
	// Ticket key files are named in nginx.conf: they come before rendering.
	if err := a.ensureSessionTicketKeys(ctx, plan); err != nil {
		a.fail(cfg, key, err) // transient: retried with the next sync
		return
	}
	a.attachSessionTicketKeys(plan)
	// A certificate that does not load is left out (certificate-isolation-v1).
	fetched, err := a.ensureCertificates(ctx, plan)
	if err != nil {
		a.fail(cfg, key, err)
		return
	}
	// OCSP responses the node holds are stapled; ocspLoop fetches the
	// missing and stale ones after the apply.
	certs, err := a.attachCertificates(plan, fetched)
	if err != nil {
		a.fail(cfg, key, err)
		return
	}
	plan.Warnings = append(plan.Warnings, certs.warnings()...)
	// The client certificates sites present to origins: one that does not
	// load fails the apply (the last-known-good configuration stays).
	if err := a.ensureOriginClientCertificates(ctx, plan); err != nil {
		a.fail(cfg, key, err)
		return
	}
	a.attachOriginClientCertificates(plan)
	// Extension packages are named in nginx.conf: they come before
	// rendering; one that fails is left out, not the configuration.
	if err := a.ensureExtensions(ctx, plan); err != nil {
		a.fail(cfg, key, err)
		return
	}
	for _, w := range plan.Warnings {
		a.log.Warn("configuration warning", "revision", cfg.GetRevision(), "warning", w)
	}
	a.activationMu.Lock()
	defer a.activationMu.Unlock()
	if err := a.loadTierFence(); err != nil {
		a.fail(cfg, key, errors.Join(err, a.revokeTierClients(plan)))
		return
	}
	if a.tierFence != nil && cfg.GetRevision() < a.tierFence.Revision {
		a.fail(cfg, key, fmt.Errorf("configuration revision %d predates tier revocation revision %d",
			cfg.GetRevision(), a.tierFence.Revision))
		return
	}
	if err := a.applyPlanLocked(ctx, plan, false); err != nil {
		if errors.Is(err, errReloadDeferred) {
			if previousConfig != nil {
				if rerr := a.restoreReloadCredentials(previousCredentials); rerr != nil {
					a.fail(cfg, key, rerr)
				}
				if err := a.pruneDeferredCredentials(previousConfig, cfg); err != nil {
					a.log.Warn("cannot clean deferred candidate credentials; preserving stored LKG material", "err", err)
				}
			}
			return
		}
		a.fail(cfg, key, err)
		return
	}
	persistErr := a.lkg.Save(cfg)
	if persistErr != nil {
		persistErr = fmt.Errorf("cannot persist last-known-good configuration: %w", persistErr)
	} else {
		persistErr = a.confirmTierFence(cfg)
	}
	if persistErr != nil {
		if previousPlan == nil {
			previousPlan = configir.Bootstrap(a.cfg.DefaultPort)
		}
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.ReloadTimeout+a.cfg.PushTimeout+5*time.Second)
		a.mu.Lock()
		var clients []string
		if a.desired != nil {
			clients = a.desired.TierClients
		}
		previousPlan, _ = restrictTierClients(previousPlan, clients)
		a.mu.Unlock()
		restoreErr := a.applyPlanLocked(recovery, previousPlan, true)
		cancel()
		if previousConfig != nil {
			restoreErr = errors.Join(restoreErr, a.lkg.Save(previousConfig))
		}
		// Repeated disk failures must not briefly reactivate the rejected table on
		// every watch/poll. Retry after the same cooldown as a rejected revision,
		// or immediately when a new revision arrives.
		a.fail(cfg, key, &permanentError{errors.Join(persistErr, restoreErr)})
		return
	}
	a.mu.Lock()
	a.applied, a.appliedAt = cfg, time.Now()
	a.state = nodev1.ApplyState_APPLY_STATE_APPLIED
	a.message = summarizeWarnings(plan.Warnings)
	a.rejectedKey = ""
	a.tierRestorePending = false
	a.certUse = certs
	a.mu.Unlock()
	a.saveCertificateFailures(cfg, certs)
	a.pruneSecrets(cfg, previousConfig)
	a.pruneChallengeKeys(cfg, previousConfig)
	a.pruneSessionTicketKeys(cfg, previousConfig)
	a.pruneOriginClientCertificates(cfg, previousConfig)
	a.log.Info("configuration applied", "revision", cfg.GetRevision(), "sites", len(plan.Sites), "warnings", len(plan.Warnings),
		nodelog.EventKey, nodelog.EventConfigApplied)
	a.triggerKernel() // platform allow lists may have changed
	a.triggerOCSP()
	a.triggerReport()
}

// fail records a failed apply; the previous configuration keeps serving.
func (a *Agent) fail(cfg *nodev1.NodeConfig, key string, err error) {
	var perm *permanentError
	isPerm := errors.As(err, &perm)
	a.mu.Lock()
	a.state = nodev1.ApplyState_APPLY_STATE_FAILED
	a.message = truncate(fmt.Sprintf("revision %d not applied: %v", cfg.GetRevision(), err))
	if isPerm {
		a.rejectedKey, a.rejectedAt = key, time.Now()
	}
	applied := a.applied.GetRevision()
	a.mu.Unlock()
	a.log.Error("configuration not applied; still serving the previous configuration",
		"revision", cfg.GetRevision(), "serving_revision", applied, "err", err)
	a.triggerReport()
}
