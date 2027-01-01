package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/fsutil"
	"github.com/marvinli001/edgeweir-node/internal/render"
)

// extraFeatures are the features that depend on this node's files or
// flags rather than on the agent version: GeoIP databases, OpenResty
// modules and the image and Markdown converters. Sites may use them
// (configir.Options.ExtraFeatures) and ReportStatus announces them.
func (a *Agent) extraFeatures() []string {
	out := append(slices.Clone(a.geoFeatures), a.moduleFeatures...)
	if a.cfg.Extensions.Disabled {
		out = slices.DeleteFunc(out, func(feature string) bool {
			return feature == configir.FeatureExtensionsEarlyHints || feature == configir.FeatureExtensionsCacheOnly
		})
	}
	if a.cfg.Image.Workers > 0 {
		out = append(out, configir.FeatureImageConvert)
	}
	if a.cfg.Markdown.Workers > 0 {
		out = append(out, configir.FeatureMarkdown)
	}
	if !a.cfg.Extensions.Disabled {
		out = append(out, configir.FeatureExtensions, configir.FeatureExtensionsV2, configir.FeatureExtensionsNode)
	}
	return out
}

// StorageFeatures checks the same installed data plane at enrollment and heartbeat.
func StorageFeatures(dir string) []string {
	if dir == "" {
		return nil
	}
	source, err := os.ReadFile(filepath.Join(dir, "edgeweir", "obs.lua"))
	if err != nil || len(source) == 0 {
		return nil
	}
	wiring, err := os.ReadFile(filepath.Join(dir, "edgeweir", "origin.lua"))
	if err != nil || !bytes.Contains(wiring, []byte("edgeweir.obs")) {
		return nil
	}
	return []string{configir.FeatureOBS}
}

var errNoModSecurity = errors.New("no ModSecurity module")

// detectModules finds the optional OpenResty modules this node can use:
// brotli-v1 and zstd-v1 from the configure arguments of `nginx -V`,
// modsecurity-v1 when the ModSecurity module and the OWASP CRS load in a
// configuration test, origin-proxy-protocol-v1 when an upstream with
// proxy_protocol_header passes one.
func (a *Agent) detectModules(ctx context.Context) {
	features, err := a.engine.ModuleFeatures(ctx)
	if err != nil {
		a.log.Warn("cannot list the engine's modules (nginx -V)", "err", err)
	}
	features = append(features, InstalledFeatures(a.cfg.Render.LuaDir)...)
	features = append(features, ProbePolicyFeatures(ctx, a.engine, a.cfg.Render, a.log)...)
	if err := a.probeUpstreamProxyProtocol(ctx); err == nil {
		features = append(features, configir.FeatureOriginProxyProtocol)
	} else {
		a.log.Warn("OpenResty cannot send PROXY protocol to HTTP origins (edgeweir-openresty 1.31.1.1-3 or later can)", "err", err)
	}
	if !a.cfg.Extensions.Disabled {
		if err := a.probeCacheOnly(ctx); err == nil {
			features = append(features, configir.FeatureExtensionsCacheOnly)
		} else {
			a.log.Warn("OpenResty cannot enforce local cache reads", "err", err)
		}
		if err := a.probeEarlyHints(ctx); err == nil {
			features = append(features, configir.FeatureExtensionsEarlyHints)
		} else {
			a.log.Warn("OpenResty cannot send extension informational responses", "err", err)
		}
	}
	slices.Sort(features)
	a.moduleFeatures = slices.Compact(features)
	a.log.Info("OpenResty modules detected", "features", a.moduleFeatures)
}

// InstalledFeatures reports the same installed Lua policies at enrollment and heartbeat.
func InstalledFeatures(dir string) []string {
	if dir == "" {
		return nil
	}
	features := append(StorageFeatures(dir), DefenseFeatures(dir)...)
	if source, err := os.ReadFile(filepath.Join(dir, "edgeweir", "puzzle.lua")); err == nil && len(source) > 0 {
		features = append(features, configir.FeatureChallengeV4)
	}
	return features
}

func ProbePolicyFeatures(ctx context.Context, eng Engine, p render.Params, log *slog.Logger) []string {
	var features []string
	if err := ProbeJA3(ctx, eng, p); err == nil {
		features = append(features, configir.FeatureJA3)
	} else {
		log.Warn("OpenResty cannot read complete ClientHello extensions for JA3", "err", err)
	}
	if err := probeModSecurity(ctx, eng, p, false); err == nil {
		features = append(features, configir.FeatureModSecurity)
		if err := probeModSecurity(ctx, eng, p, true); err == nil {
			features = append(features, configir.FeatureWAFCategories, configir.FeatureWAFObserve)
		} else {
			log.Warn("WAF category policies unavailable", "err", err)
		}
	} else if !errors.Is(err, errNoModSecurity) {
		log.Warn("ModSecurity module unusable; sites cannot run the OWASP CRS on this node", "err", err)
	}
	return features
}

// probeModSecurity tests a configuration that loads the ModSecurity module
// and the CRS the way a CRS site would.
func probeModSecurity(ctx context.Context, eng Engine, p render.Params, categories bool) error {
	p = p.WithDefaults()
	if p.ModSecurityModule == "" {
		return errNoModSecurity
	}
	for _, f := range []string{p.ModSecurityModule, filepath.Join(p.CRSDir, "crs-setup.conf"), filepath.Join(p.CRSDir, "rules")} {
		if _, err := os.Stat(f); err != nil {
			return err
		}
	}
	plan := &configir.Plan{Sites: []configir.Site{{ID: "probe", WAF: &configir.WAF{
		Mode: configir.WAFModeDetect, ParanoiaLevel: 1, AnomalyThreshold: 5, RequestBodyLimit: 131072,
		ExcludedRuleIDs: []uint32{920350},
	}}}}
	if categories {
		w := plan.Sites[0].WAF
		w.Categories = make(map[string]string)
		for _, category := range configir.WAFCategories {
			w.Categories[category] = "observe"
		}
	}
	_, modsec, err := render.ModSecurityConf(p, plan)
	if err != nil {
		return err
	}
	dir := filepath.Join(p.Prefix, "conf")
	modsecPath := filepath.Join(dir, "modsecurity-probe.conf")
	confPath := filepath.Join(dir, "modsecurity-probe.nginx.conf")
	defer func() {
		_ = os.Remove(modsecPath)
		_ = os.Remove(confPath)
	}()
	probe := render.ModSecurityProbe
	if categories {
		probe = render.WAFCategoryProbe
	}
	conf, err := probe(p, modsecPath)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(modsecPath, modsec, 0o644); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(confPath, conf, 0o644); err != nil {
		return err
	}
	if categories {
		return eng.ProbeLua(ctx, confPath)
	}
	if err := eng.Test(ctx, confPath); err != nil {
		return fmt.Errorf("ModSecurity and the OWASP CRS do not load: %w", err)
	}
	return nil
}

// probeUpstreamProxyProtocol tests a configuration whose upstream writes a
// PROXY protocol header (render.UpstreamProxyProtocolProbe).
func (a *Agent) probeUpstreamProxyProtocol(ctx context.Context) error {
	p := a.cfg.Render.WithDefaults()
	conf, err := render.UpstreamProxyProtocolProbe(p)
	if err != nil {
		return err
	}
	path := filepath.Join(p.Prefix, "conf", "proxy-protocol-probe.nginx.conf")
	defer func() { _ = os.Remove(path) }()
	if err := fsutil.WriteFileAtomic(path, conf, 0o644); err != nil {
		return err
	}
	return a.engine.Test(ctx, path)
}

// ProbeJA3 is shared by enrollment and status reporting. A cluster may
// already require JA3 when it admits a new node.
func ProbeJA3(ctx context.Context, eng Engine, p render.Params) error {
	conf, err := render.JA3Probe(p)
	if err != nil {
		return err
	}
	path := filepath.Join(p.Prefix, "ja3-probe.nginx.conf")
	defer func() { _ = os.Remove(path) }()
	if err := fsutil.WriteFileAtomic(path, conf, 0o644); err != nil {
		return err
	}
	return eng.ProbeLua(ctx, path)
}

func (a *Agent) probeEarlyHints(ctx context.Context) error {
	p := a.cfg.Render.WithDefaults()
	conf, err := render.EarlyHintsProbe(p)
	if err != nil {
		return err
	}
	path := filepath.Join(p.Prefix, "conf", "early-hints-probe.nginx.conf")
	defer func() { _ = os.Remove(path) }()
	if err := fsutil.WriteFileAtomic(path, conf, 0o644); err != nil {
		return err
	}
	return a.engine.ProbeLua(ctx, path)
}

func (a *Agent) probeCacheOnly(ctx context.Context) error {
	p := a.cfg.Render.WithDefaults()
	conf, err := render.CacheOnlyProbe(p)
	if err != nil {
		return err
	}
	path := filepath.Join(p.Prefix, "conf", "cache-only-probe.nginx.conf")
	defer func() { _ = os.Remove(path) }()
	if err := fsutil.WriteFileAtomic(path, conf, 0o644); err != nil {
		return err
	}
	return a.engine.ProbeLua(ctx, path)
}

// installModSecurityConf writes the CRS configuration plan needs next to
// nginx.conf (named after its content, so the running nginx keeps its own
// file until it reloads). It returns the path, or "" when no site runs the
// CRS.
func (a *Agent) installModSecurityConf(plan *configir.Plan) (string, error) {
	path, conf, err := render.ModSecurityConf(a.cfg.Render, plan)
	if err != nil || path == "" {
		return "", err
	}
	if err := fsutil.WriteFileAtomic(path, conf, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// removeStaleModSecurityConfs deletes the CRS configurations of earlier
// nginx.conf files; keep is the one in use ("" when none).
func (a *Agent) removeStaleModSecurityConfs(keep string) {
	dir := filepath.Join(a.cfg.Render.WithDefaults().Prefix, "conf")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if render.IsModSecurityConf(e.Name()) && path != keep {
			if err := os.Remove(path); err != nil {
				a.log.Debug("cannot remove an old ModSecurity configuration", "path", path, "err", err)
			}
		}
	}
}
