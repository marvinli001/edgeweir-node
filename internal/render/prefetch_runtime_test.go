package render

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/configir"
)

// The external native fixture runs this rendered configuration on InstaBox.
func TestRenderWAFPrefetchFixture(t *testing.T) {
	root := os.Getenv("EDGEWEIR_PREFETCH_DIR")
	artifact := os.Getenv("EDGEWEIR_NATIVE_ARTIFACT")
	if root == "" || artifact == "" {
		t.Skip("native prefetch fixture requires explicit output and artifact directories")
	}
	luaDir, err := filepath.Abs("../../lua")
	if err != nil {
		t.Fatal(err)
	}
	p := params()
	p.Prefix, p.LuaDir, p.CacheDir = root+"/nginx", luaDir, root+"/cache"
	p.ControlSocket, p.OriginSocket = root+"/control.sock", root+"/origin.sock"
	p.EdgeSocket, p.AgentSocket = root+"/edge.sock", root+"/agent.sock"
	p.ModSecurityModule = artifact + "/ngx_http_modsecurity_module.so"
	p.ModSecurityUnicodeMap = ""
	p.WorkerProcesses = "1"
	p.CPUs = 1
	plan := &configir.Plan{
		Listeners:  []configir.Listener{{Port: 18080}},
		CacheZones: []configir.CacheZone{{Name: "edgeweir_default", MaxSizeMB: 16, KeysZoneMB: 1, InactiveSeconds: 60}},
		Sites: []configir.Site{{ID: "site", Domains: []configir.Domain{{Name: "p1.invalid"}},
			WAF: &configir.WAF{Mode: configir.WAFModeBlock, ParanoiaLevel: 1,
				AnomalyThreshold: 5, RequestBodyLimit: 131072}}},
	}
	for _, path := range []string{p.Prefix + "/conf", p.Prefix + "/logs", p.Prefix + "/tmp", p.CacheDir} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf, err := Render(p, plan)
	if err != nil {
		t.Fatal(err)
	}
	conf = append([]byte("env LUA_PATH;\nenv LUA_CPATH;\n"), conf...)
	conf = bytes.Replace(conf, []byte("access_log off;"), []byte(
		"log_format fixture '$status $modsecurity_intervention $modsecurity_triggered_rules';\n"+
			"    access_log "+root+"/access.log fixture;"), 1)
	path, _, err := ModSecurityConf(p, plan)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		root + "/nginx.conf": conf,
		path: []byte("SecRuleEngine On\nSecRequestBodyAccess On\nSecAuditEngine Off\n" +
			"SecRule REQUEST_HEADERS:Content-Type \"^application/json\" " +
			"\"id:200001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n" +
			"SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,deny,status:400,log\"\n" +
			"SecRule REQUEST_HEADERS:X-P1-Block \"@streq yes\" " +
			"\"id:390000,phase:1,deny,status:403,log,msg:'synthetic prefetch marker'\"\n"),
	} {
		if err := os.WriteFile(name, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
