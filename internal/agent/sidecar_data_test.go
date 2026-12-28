package agent

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func TestSidecarIndexTransition(t *testing.T) {
	dir := t.TempDir()
	site := filepath.Join(dir, "site")
	if err := os.Mkdir(site, 0o750); err != nil {
		t.Fatal(err)
	}
	item := func(name, body string) configir.ExtensionDataItem {
		return configir.ExtensionDataItem{Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))), Size: int64(len(body))}
	}
	e := configir.Extension{ID: "sample"}
	x := configir.SiteExtension{ID: e.ID, Data: []configir.ExtensionDataItem{item("config", "old")}}
	plan := &configir.Plan{Revision: 1, Sites: []configir.Site{{ID: "site", Extensions: []configir.SiteExtension{x}}}}
	a := &Agent{ext: extRuntime{indexes: map[string]string{}}}
	sync := func() error { return a.writeSidecarIndex(t.Context(), plan, e, dir, os.Getegid()) }
	index := func(revision uint64, want string) string {
		t.Helper()
		var idx sidecarIndex
		raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
		if err != nil || json.Unmarshal(raw, &idx) != nil || idx.Revision != revision {
			t.Fatalf("unexpected index %s: %v", raw, err)
		}
		path := idx.Sites["site"].Data[0].Path
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("unexpected artifact: %s %v", data, err)
		}
		return path
	}
	seed := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(site, "config"), []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	seed("old")
	if err := sync(); err != nil {
		t.Fatal(err)
	}
	old := index(1, "old")
	seed("new")
	plan.Revision++
	plan.Sites[0].Extensions[0].Data = []configir.ExtensionDataItem{item("config", "new"), item("other", "missing")}
	if sync() == nil {
		t.Fatal("published a partial index")
	}
	index(1, "old")
	plan.Sites[0].Extensions[0].Data = plan.Sites[0].Extensions[0].Data[:1]
	if err := sync(); err != nil {
		t.Fatal(err)
	}
	index(2, "new")
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("obsolete artifact not removed: %v", err)
	}
}

func TestSidecarSecretRotation(t *testing.T) {
	e := configir.Extension{ID: "example", State: "loaded", Enabled: true, Dir: "/package", SecretVersion: 2}
	for _, disabled := range []bool{false, true} {
		a := &Agent{ext: extRuntime{secrets: map[string]*nodev1.ExtensionSecret{e.ID: {Version: 1}}}}
		plan := &configir.Plan{Extensions: []configir.Extension{e}, ExtensionsDisabled: disabled}
		a.syncSecrets(t.Context(), plan)
		if a.ext.secrets[e.ID] != nil {
			t.Fatal("kept a secret after disable or offline rotation")
		}
	}
}

func TestSidecarELF(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return
	}
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := map[string]string{"amd64": "arm64", "arm64": "amd64"}[runtime.GOARCH]
	if checkSidecarELF(data, runtime.GOARCH) != nil || checkSidecarELF(data, other) == nil || checkSidecarELF(data[:64], runtime.GOARCH) == nil {
		t.Fatal("invalid native sidecar selection")
	}
	data[7] = 9 // EI_OSABI: FreeBSD
	if checkSidecarELF(data, runtime.GOARCH) == nil {
		t.Fatal("accepted non-Linux executable")
	}
}
