package agent

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
)

func sidecarSites(plan *configir.Plan, id string) []configir.Site {
	var sites []configir.Site
	for _, site := range plan.Sites {
		if slices.ContainsFunc(site.Extensions, func(x configir.SiteExtension) bool { return x.ID == id }) {
			sites = append(sites, site)
		}
	}
	return sites
}

// Keep the socket path below sun_path even for long extension and site IDs.
func siteName(key string) string { return fmt.Sprintf(".ewx-%x", sha256.Sum256([]byte(key)))[:37] }

func (a *Agent) siteSocket(key string) string {
	return filepath.Join(a.cfg.Render.WithDefaults().ExtensionSocketDir, siteName(key), "s")
}

func (a *Agent) copySidecar(src, dst string) error {
	a.ext.packageMu.Lock()
	defer a.ext.packageMu.Unlock()
	return copyPackage(src, dst)
}

// Do not send a heartbeat on every change in available concurrency.
func sameSiteStatus(old, next []byte, r, s *sidecarReceipts) bool {
	if r == nil || s == nil {
		return r == s
	}
	if r.revision != s.revision || !maps.Equal(r.loaded, s.loaded) || !maps.Equal(r.sites, s.sites) {
		return false
	}
	x, y := receiptObject(old), receiptObject(next)
	for _, k := range []string{"protocol", "binding_lease", "failed_sites", "sites"} {
		if string(x[k]) != string(y[k]) {
			return false
		}
	}
	return true
}

// Recheck on each publication as well as during supervision. A stuck
// health probe or a stalled supervision loop must never renew isolation.
func (p *sidecarProc) verified() bool {
	return p.ready && p.state == "running" && p.pid > 0 && time.Since(p.verifiedAt) < 3*time.Second && p.intact != nil && p.intact()
}

func (a *Agent) siteDetails(plan *configir.Plan, e configir.Extension, loaded bool) string {
	sites := sidecarSites(plan, e.ID)
	status := map[string]uint64{"sites": uint64(len(sites)), "revision": plan.Revision}
	receipts := map[string]string{}
	verified := 0
	seen := map[int]bool{}
	a.ext.mu.Lock()
	defer a.ext.mu.Unlock()
	for _, site := range sites {
		p := a.ext.sidecars[e.ID+"|"+site.ID]
		if p == nil || p.sha != e.SHA256 || p.site != site.ID {
			continue
		}
		p.mu.Lock()
		var m map[string]uint64
		r := p.receipts
		one := &configir.Plan{Revision: plan.Revision, Sites: []configir.Site{site}}
		if !p.verified() || seen[p.pid] || r == nil || !r.matches(one, e.ID) || json.Unmarshal(p.status, &m) != nil ||
			m["sites"] != 1 || m["revision"] != plan.Revision || m["receipts"] != 1 || m["failed_sites"] > 1 {
			p.mu.Unlock()
			continue
		}
		seen[p.pid] = true
		if digest, ok := r.loaded[site.ID]; ok {
			receipts[site.ID] = digest
		}
		p.mu.Unlock()
		for _, k := range []string{"protocol", "binding_lease", "receipts"} {
			if verified == 0 {
				status[k] = m[k]
			} else if status[k] != m[k] {
				status[k] = 0
			}
		}
		status["failed_sites"] += m["failed_sites"]
		status["available"] += m["available"]
		verified++
	}
	ok := loaded && runnable(plan, e) && verified > 0 && verified == len(sites)
	sc := map[string]any{"state": "unhealthy", "isolation_mode": "per-site", "verified_sites": verified, "isolation_verified": ok, "isolated": ok}
	if ok {
		sc["state"], sc["status"], sc["receipts"] = "running", status, receipts
	}
	raw, _ := json.Marshal(map[string]any{"sidecar": sc})
	if len(raw) > 65536 {
		return ""
	}
	return string(raw)
}
