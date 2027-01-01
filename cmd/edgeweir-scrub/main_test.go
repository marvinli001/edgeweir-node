package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/configstore"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func TestOfflineRestore(t *testing.T) {
	work, clean := t.TempDir(), t.TempDir()
	token := rand.Text()
	input, _ := json.Marshal([]string{token})
	save := func(dir, value string) {
		t.Helper()
		cfg := &nodev1.NodeConfig{Revision: 7, Sites: []*nodev1.Site{{Id: "demo", Extensions: []*nodev1.SiteExtension{{
			Id: "sample", ConfigJson: `{"secrets":{"retired":"` + value + `"}}`,
		}}}}}
		cfg.ContentHash, _ = configir.ContentHash(cfg)
		if err := (configstore.Store{Dir: dir}).Save(cfg); err != nil {
			t.Fatal(err)
		}
	}
	save(work, token)
	save(clean, "")
	exercise := func(replacements string, apply bool, want int) {
		t.Helper()
		var log bytes.Buffer
		code := run(work, replacements, apply, bytes.NewReader(input), &log)
		if strings.Contains(log.String(), token) || strings.Contains(log.String(), "cache") {
			t.Fatal("report leaked input")
		}
		t.Logf("apply=%t exit=%d %s", apply, code, log.String())
		if code != want {
			t.Fatalf("expected exit %d", want)
		}
	}
	write := func(dir, name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(work, "old.log", base64.StdEncoding.EncodeToString([]byte(token)))
	write(work, "cache", strings.Repeat(".", (256<<10)-5)+token)
	write(clean, "cache", "invalidated")
	exercise("", false, 1)
	exercise(clean, false, 2)
	exercise(clean, true, 2)
	write(clean, "old.log", "redacted")
	exercise(clean, false, 1)
	exercise(clean, true, 0)
	exercise(clean, true, 0)
	exercise("", false, 0)
	if _, _, err := (configstore.Store{Dir: work}).Load(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(clean, filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	exercise("", false, 2)
}
