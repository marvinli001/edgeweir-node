package render

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
)

func TestWAFCategoryGuard(t *testing.T) {
	p, plan := wafParams(), wafPlan()
	_, old, err := ModSecurityConf(p, plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.Sites[0].WAF.Categories = map[string]string{}
	_, empty, err := ModSecurityConf(p, plan)
	if err != nil || !bytes.Equal(old, empty) {
		t.Fatal("empty override changed CRS")
	}
	p.CRSDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(p.CRSDir, "rules"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.CRSDir, "crs-setup.conf"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	plan.Sites[0].WAF.Categories["xss"] = "observe"
	if _, _, err := ModSecurityConf(p, plan); err == nil || !bytes.Contains([]byte(err.Error()), []byte(configir.WAFCatalogVersion)) {
		t.Fatalf("catalog mismatch: %v", err)
	}
	p.ModSecurityModule = ""
	if _, _, err := ModSecurityConf(p, plan); err == nil {
		t.Fatal("missing module")
	}
}

// test/e2e/waf-categories.py runs these configurations in a private network.
func TestWAFCategoryFixture(t *testing.T) {
	root := os.Getenv("EDGEWEIR_WAF_DIR")
	if root == "" {
		t.Skip("requires native OpenResty and packaged CRS")
	}
	p := params()
	p.Prefix, p.CacheDir = root+"/nginx", root+"/cache"
	p.LuaDir, _ = filepath.Abs("../../lua")
	p.ControlSocket, p.OriginSocket = root+"/control.sock", root+"/origin.sock"
	p.EdgeSocket, p.AgentSocket = root+"/edge.sock", root+"/agent.sock"
	p.ModSecurityModule, p.CRSDir = os.Getenv("MOD"), os.Getenv("CRS")
	p.ModSecurityUnicodeMap = filepath.Join(p.CRSDir, "../modsecurity/unicode.mapping")
	p.WorkerProcesses, p.CPUs = "1", 1
	for _, dir := range []string{p.Prefix + "/conf", p.Prefix + "/logs", p.Prefix + "/tmp", p.CacheDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, data []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	plan := &configir.Plan{
		OriginAllowedCIDRs: []string{"127.0.0.0/8"},
		Listeners:          []configir.Listener{{Port: 18080}},
		CacheZones:         []configir.CacheZone{{Name: configir.DefaultCacheZone, MaxSizeMB: 16, KeysZoneMB: 1, InactiveSeconds: 60}},
	}
	for _, id := range []string{"a", "ab", "detect", "strict", "pl3", "pl4", "threshold", "body", "nobody", "grpc", "off", "all"} {
		s := configir.Site{ID: id, Domains: []configir.Domain{{Name: id + ".test"}}, CacheZone: configir.DefaultCacheZone,
			Origins:    []configir.Origin{{ID: "origin", Scheme: "http", Address: "127.0.0.1", Port: 18081, Weight: 1}},
			CacheRules: []configir.CacheRule{{ID: "cache", Action: "cache", TTL: 60, Mode: "override", Paths: []string{"/cache"}}},
			WAF:        &configir.WAF{Mode: "block", ParanoiaLevel: 1, AnomalyThreshold: 5, RequestBodyLimit: 131072}}
		switch id {
		case "a", "ab":
			s.WAF.Exclusions = []configir.WAFExclusion{
				wafEntry(id, "/except", true, []uint32{942100}, nil),
				wafEntry(id, "/target", true, []uint32{942100}, []string{"ARGS:b"}),
			}
		case "detect":
			s.WAF.Mode = "detect"
		case "pl3":
			s.WAF.ParanoiaLevel = 3
		case "pl4":
			s.WAF.ParanoiaLevel = 4
		case "threshold":
			s.WAF.AnomalyThreshold = 6
		case "strict":
			s.WAF.AnomalyThreshold = 3
		case "body":
			s.WAF.RequestBodyLimit = 64
		case "nobody":
			s.WAF.RequestBodyLimit = 0
		case "grpc":
			s.GRPC = true
			s.OriginHTTP2 = true
		case "off":
			s.WAF = nil
		}
		plan.Sites = append(plan.Sites, s)
	}
	var baseline []byte
	for rev, stage := range []string{"baseline", "empty", "categories", "rollback"} {
		plan.Revision = uint64(rev + 1)
		plan.ContentHash = stage
		for i := range plan.Sites {
			s := &plan.Sites[i]
			if s.WAF == nil {
				continue
			}
			s.WAF.Categories = nil
			if stage == "empty" {
				s.WAF.Categories = map[string]string{}
			}
			if stage != "categories" {
				continue
			}
			switch s.ID {
			case "a", "threshold", "detect":
				s.WAF.Categories = map[string]string{"xss": "observe", "sqli": "standard"}
			case "ab":
				s.WAF.Categories = map[string]string{"sqli": "observe", "xss": "standard"}
			case "strict":
				s.WAF.Categories = map[string]string{"sqli": "strict"}
			case "pl3":
				s.WAF.Categories = map[string]string{"xss": "standard"}
			case "all":
				s.WAF.Categories = map[string]string{}
				for _, name := range configir.WAFCategories {
					s.WAF.Categories[name] = "observe"
				}
			}
		}
		path, rules, err := ModSecurityConf(p, plan)
		write(path, rules, err)
		if stage == "categories" {
			probe, err := WAFCategoryProbe(p, path)
			write(root+"/probe.conf", probe, err)
		}
		conf, err := Render(p, plan)
		if err != nil {
			t.Fatal(err)
		}
		if stage == "baseline" {
			baseline = conf
		}
		if stage != "categories" && !bytes.Equal(baseline, conf) {
			t.Fatal(stage + " changed inherited configuration")
		}
		conf = bytes.Replace(conf, []byte("access_log off;"), []byte(`log_format fixture '$host $status $modsecurity_intervention $modsecurity_triggered_rules $upstream_cache_status';
    access_log `+root+`/access.log fixture;
    server {
        listen 127.0.0.1:18081;
        http2 on;
        access_log `+root+`/origin.log fixture;
        location / { add_header Grpc-Status 0; return 200 "served"; }
    }`), 1)
		write(root+"/"+stage+".conf", conf, nil)
		table, err := json.Marshal(dataplane.FromPlan(plan))
		write(root+"/"+stage+".json", table, err)
	}
}
