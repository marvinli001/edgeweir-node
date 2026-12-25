package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"os"
	"runtime/debug"

	"github.com/marvinli001/edgeweir-node/internal/version"
)

// Online upgrades replace the agent and Lua, while native packages are
// installed separately. Keep their minimum here visible to operators.
const minimumOpenRestyPackage = "1.31.1.1-6"

type runtimeRequirements struct {
	AgentVersion       string `json:"agent_version"`
	OpenRestyPackage   string `json:"minimum_openresty_package"`
	ModSecurityPackage string `json:"minimum_modsecurity_package_when_enabled"`
	LibModSecurity     string `json:"minimum_libmodsecurity"`
	Connector          string `json:"minimum_modsecurity_nginx"`
	NativeUpgrade      bool   `json:"online_upgrade_updates_native_packages"`
}

func requiredRuntime() runtimeRequirements {
	return runtimeRequirements{
		AgentVersion: version.Version, OpenRestyPackage: minimumOpenRestyPackage,
		ModSecurityPackage: minimumOpenRestyPackage, LibModSecurity: "3.0.19", Connector: "1.0.6",
	}
}

func printRuntimeRequirements(out io.Writer) int {
	if err := json.NewEncoder(out).Encode(requiredRuntime()); err != nil {
		return 1
	}
	return 0
}

func logRuntimeRequirements(log *slog.Logger) {
	r := requiredRuntime()
	log.Info("node native runtime requirements; online upgrades update the agent and Lua only",
		"minimum_openresty_package", r.OpenRestyPackage,
		"minimum_modsecurity_package_when_enabled", r.ModSecurityPackage,
		"minimum_libmodsecurity", r.LibModSecurity, "minimum_modsecurity_nginx", r.Connector)
}

func logGoMemoryBudget(log *slog.Logger, role string) {
	limit := debug.SetMemoryLimit(-1)
	_, explicit := os.LookupEnv("GOMEMLIMIT")
	log.Info("Go memory budget", "role", role, "gomemlimit_bytes", limit,
		"gomemlimit_unlimited", limit == math.MaxInt64, "gomemlimit_explicit", explicit)
}
