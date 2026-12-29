package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func cfg(t *testing.T, rev uint64, siteID string) *nodev1.NodeConfig {
	t.Helper()
	c := &nodev1.NodeConfig{
		Revision:  rev,
		ClusterId: "c1",
		Sites:     []*nodev1.Site{{Id: siteID, Enabled: true, Domains: []*nodev1.Domain{{Name: siteID + ".test"}}}},
	}
	h, err := configir.ContentHash(c)
	if err != nil {
		t.Fatal(err)
	}
	c.ContentHash = h
	return c
}

func TestSaveLoadAndBackup(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "config")}
	if _, _, err := s.Load(); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("empty store: err = %v, want ErrNoConfig", err)
	}

	c1 := cfg(t, 1, "a")
	c2 := cfg(t, 2, "b")
	if err := s.Save(c1); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(c2); err != nil {
		t.Fatal(err)
	}

	got, file, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if file != CurrentFile || !proto.Equal(got, c2) {
		t.Fatalf("Load = %v from %s, want revision 2 from current", got, file)
	}
	for _, name := range []string{CurrentFile, PreviousFile} {
		st, err := os.Stat(filepath.Join(s.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, want 0600", name, st.Mode().Perm())
		}
	}

	// A new Store instance (agent restart) reloads the same LKG.
	again, _, err := Store{Dir: s.Dir}.Load()
	if err != nil || again.GetRevision() != 2 {
		t.Fatalf("reload after restart: %v, %v", again, err)
	}
}

func TestLoadFallsBackToBackup(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if err := s.Save(cfg(t, 1, "a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(cfg(t, 2, "b")); err != nil {
		t.Fatal(err)
	}

	// Corrupt the current file: the hash check must reject it.
	cur := filepath.Join(s.Dir, CurrentFile)
	tampered := cfg(t, 2, "b")
	tampered.Sites[0].Id = "evil"
	data, _ := proto.Marshal(tampered)
	if err := os.WriteFile(cur, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, file, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if file != PreviousFile || got.GetRevision() != 1 {
		t.Fatalf("Load = revision %d from %s, want revision 1 from backup", got.GetRevision(), file)
	}

	// Garbage in both files: error.
	if err := os.WriteFile(filepath.Join(s.Dir, PreviousFile), []byte("\xff\xff"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Load(); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("err = %v, want ErrNoConfig", err)
	}
}

func TestGuardSurvivesCorruptCurrent(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if err := s.Save(cfg(t, 1, "a")); err != nil {
		t.Fatal(err)
	}
	protected := cfg(t, 2, "a")
	protected.RequiredFeatures = []string{configir.FeatureExtensionsCacheOnly}
	protected.ContentHash, _ = configir.ContentHash(protected)
	if err := s.Save(protected); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.Dir, CurrentFile)); err != nil {
		t.Fatal(err)
	}
	if got, file, err := s.Load(); err != nil || file != PreviousFile || !proto.Equal(got, protected) {
		t.Fatalf("lost guard on restart: %s %v", file, err)
	}
}

func TestWAFCategoryRestartAndRollback(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	c := cfg(t, 1, "a")
	c.RequiredFeatures = []string{configir.FeatureModSecurity, configir.FeatureWAFCategories, configir.FeatureWAFObserve}
	w := &nodev1.SiteWaf{Mode: "block", ParanoiaLevel: 3, AnomalyThreshold: 5,
		CategoryPolicy: &nodev1.WafCategoryPolicy{CatalogVersion: configir.WAFCatalogVersion,
			Overrides: []*nodev1.WafCategoryOverride{{Category: "xss", Mode: "observe"}}}}
	c.Sites[0].OriginPool = &nodev1.OriginPool{Id: "pool", Origins: []*nodev1.Origin{
		{Id: "o", Address: "origin.test", Port: 80, Weight: 1},
	}}
	c.Sites[0].Waf = w
	for _, restore := range []bool{false, true} {
		if restore {
			c.Revision++
			c.RequiredFeatures = c.RequiredFeatures[:1]
			w.CategoryPolicy = nil
		}
		var err error
		c.ContentHash, err = configir.ContentHash(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Save(c); err != nil {
			t.Fatal(err)
		}
		got, _, err := Store{Dir: s.Dir}.Load()
		if err != nil || !proto.Equal(c, got) {
			t.Fatalf("policy after restart: %v", err)
		}
		plan, err := configir.Build(got, configir.Options{ExtraFeatures: c.RequiredFeatures})
		if err != nil || len(plan.Sites) != 1 || (plan.Sites[0].WAF.Categories["xss"] == "observe") == restore {
			t.Fatalf("active policy after restore=%v: %v", restore, err)
		}
		if _, err := configir.Build(got, configir.Options{ExtraFeatures: []string{configir.FeatureModSecurity}}); (err == nil) != restore {
			t.Fatalf("legacy capability gate after restore=%v: %v", restore, err)
		}
	}
}
