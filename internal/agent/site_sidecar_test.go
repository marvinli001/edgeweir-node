package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
)

func TestPerSiteIsolation(t *testing.T) {
	a := &Agent{ext: extRuntime{indexes: map[string]string{}, sidecars: map[string]*sidecarProc{}}}
	a.cfg.Extensions.SidecarMode = "per-site"
	e := configir.Extension{ID: "example", SHA256: "abc", Enabled: true, State: "loaded", Dir: "/dir"}
	plan := &configir.Plan{Revision: 7}
	check := func(want bool) {
		t.Helper()
		var got struct {
			Sidecar struct {
				Verified bool              `json:"isolation_verified"`
				Isolated bool              `json:"isolated"`
				Mode     string            `json:"isolation_mode"`
				Receipts map[string]string `json:"receipts"`
				Status   map[string]int    `json:"status"`
			}
		}
		raw := a.sidecarDetails(plan, e, true)
		if json.Unmarshal([]byte(raw), &got) != nil || got.Sidecar.Isolated != want || got.Sidecar.Verified != want || got.Sidecar.Mode != "per-site" ||
			want && (got.Sidecar.Status["sites"] != 2 || got.Sidecar.Status["binding_lease"] != 1 || got.Sidecar.Receipts == nil) ||
			!want && got.Sidecar.Receipts != nil {
			t.Fatalf("unexpected report %s", raw)
		}
	}
	check(false)
	var p *sidecarProc
	dir := t.TempDir()
	for i, id := range []string{"a", "b"} {
		site := configir.Site{ID: id, Extensions: []configir.SiteExtension{{ID: e.ID}}}
		plan.Sites = append(plan.Sites, site)
		one := &configir.Plan{Revision: 7, Sites: []configir.Site{site}}
		path := filepath.Join(dir, id)
		if err := a.writeSidecarIndex(t.Context(), one, e, path, os.Getegid()); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(path, "index.json"))
		var index sidecarIndex
		if err != nil || json.Unmarshal(body, &index) != nil || len(index.Sites) != 1 || index.Sites[id].Data == nil {
			t.Fatal("wrong site index", string(body), err)
		}
		p = &sidecarProc{pid: i + 1, site: id, sha: e.SHA256, state: "running", ready: true, verifiedAt: time.Now(), intact: func() bool { return true },
			receipts: &sidecarReceipts{revision: 7, sites: map[string]bool{id: true}},
			status:   numericStatus([]byte(`{"revision":7,"sites":1,"failed_sites":0,"receipts":1,"binding_lease":1,"protocol":2}`))}
		a.ext.sidecars[e.ID+"|"+id] = p
	}
	check(true)
	p.pid = 1
	check(false)
	p.pid = 2
	p.receipts.sites = map[string]bool{"a": true}
	check(false)
	p.receipts.sites = map[string]bool{"b": true}
	p.verifiedAt = time.Now().Add(-time.Minute)
	check(false)
	p.verifiedAt = time.Now()
	p.intact = func() bool { return false }
	check(false)
	if !a.ext.sidecars[e.ID+"|a"].verified() {
		t.Fatal("peer readiness lost")
	}
	a.cfg.Extensions.SidecarMode = "isolated"
	if a.sidecarDetails(plan, e, true) != "" {
		t.Fatal("shared process reported isolation")
	}
}
