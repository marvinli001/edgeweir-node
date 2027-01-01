package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/configir"
)

func TestOBSRestart(t *testing.T) {
	a := &Agent{cfg: Config{StateDir: t.TempDir()}}
	c := configir.Credential{OBS: true, Version: 2, AccessKey: "fixtureAK", SecretKey: "fixtureSK", SecurityToken: "fixtureToken"}
	a.creds = map[string]configir.Credential{"obs": c}
	if err := a.saveCredentialsLocked(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.credentialsPath())
	if err != nil || bytes.Contains(raw, []byte("fixture")) {
		t.Fatal("unsafe credential snapshot")
	}
	clear(a.creds)
	a.loadCredentials()
	if a.creds["obs"] != c {
		t.Fatal("lost credential")
	}
}

func TestOBSInstalled(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "edgeweir"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "edgeweir", "obs.lua"), []byte("return {}"), 0600); err != nil {
		t.Fatal(err)
	}
	if len(StorageFeatures(dir)) != 0 {
		t.Fatal("advertised OBS without proxy wiring")
	}
	if features := StorageFeatures("../../lua"); len(features) != 1 || features[0] != configir.FeatureOBS {
		t.Fatal("OBS missing from installed features")
	}
}
