package agent

import (
	"bytes"
	"github.com/marvinli001/edgeweir-node/internal/configir"
	"os"
	"testing"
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
