package configir

import (
	"testing"

	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func TestCacheOnlyWithoutPackage(t *testing.T) {
	const marker = `{"id":"read-local","header":"Example-Load-Tags","member":"read-local-v1","generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ready":false}`
	entry := &nodev1.SiteExtension{Id: "_cache_only", ConfigJson: `{"records":[` + marker + `]}`}
	site := &nodev1.Site{Extensions: []*nodev1.SiteExtension{entry}}
	rows, err := buildSiteExtensions(site, nil)
	if err != nil || len(rows) != 1 || string(rows[0].Config) != entry.ConfigJson {
		t.Fatalf("guard lost: %+v %v", rows, err)
	}
	before := &Plan{Revision: 3, Sites: []Site{{ID: "old", Domains: []Domain{{Name: "a.test"}}, Extensions: rows}}}
	after := &Plan{Revision: 4, Sites: []Site{{ID: "new", Domains: []Domain{{Name: "a.test"}}}}}
	if CheckGuardTransition(before, after) == nil || CheckGuardTransition(before, before) != nil {
		t.Fatal("lost the retained marker on a host transfer")
	}
	after.Sites[0].Extensions = rows
	after.Revision = 2
	if CheckGuardTransition(before, after) == nil {
		t.Fatal("accepted older guarded revision")
	}
	entry.ConfigJson = `{"records":[` + marker + "," + marker + `]}`
	if _, err := buildSiteExtensions(site, nil); err == nil {
		t.Fatal("duplicate marker")
	}
}
