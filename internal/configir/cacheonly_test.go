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
	entry.ConfigJson = `{"records":[` + marker + "," + marker + `]}`
	if _, err := buildSiteExtensions(site, nil); err == nil {
		t.Fatal("duplicate marker")
	}
}
