package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"
	"testing"
)

func TestRuntimeRequirements(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := realMain([]string{"version", "--runtime-requirements"}, &stdout, &stderr); code != 0 {
		t.Fatalf("runtime requirements exit=%d: %s", code, &stderr)
	}
	var result runtimeRequirements
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result != requiredRuntime() || result.NativeUpgrade {
		t.Fatalf("runtime requirements: %+v", result)
	}
	lock, err := os.ReadFile("../../packaging/openresty/sources.lock")
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range []string{
		"modsecurity " + result.LibModSecurity + " ",
		"modsecurity-nginx " + result.Connector + " ",
	} {
		if !strings.Contains(string(lock), component) {
			t.Fatalf("runtime requirement %q differs from locked build", component)
		}
	}
	native, err := os.ReadFile("../../packaging/openresty/nfpm/edgeweir-openresty.yaml")
	version, release, ok := strings.Cut(result.OpenRestyPackage, "-")
	if err != nil || !ok || !strings.Contains(string(lock), "openresty "+version+" ") ||
		!strings.Contains(string(native), "release: "+release+"\n") {
		t.Fatalf("native package minimum differs from build release: %v", err)
	}
}

func TestGoMemoryBudgetPreservesExplicitLimit(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "96MiB")
	previous := debug.SetMemoryLimit(96 << 20)
	defer debug.SetMemoryLimit(previous)
	for _, role := range []string{"agent", "supervisor"} {
		var output bytes.Buffer
		logGoMemoryBudget(slog.New(slog.NewTextHandler(&output, nil)), role)
		if debug.SetMemoryLimit(-1) != 96<<20 ||
			!strings.Contains(output.String(), "role="+role) ||
			!strings.Contains(output.String(), "gomemlimit_explicit=true") {
			t.Fatalf("memory budget changed or role missing: %s", &output)
		}
	}
}
