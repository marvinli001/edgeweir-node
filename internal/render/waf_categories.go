package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/marvinli001/edgeweir-node/internal/configir"
)

// Bind the transformation to the exact reviewed setup, chains, PL gates,
// scoring actions and data files. A new CRS still works without overrides.
func catalogFiles(dir string) ([]string, map[string]string, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "rules"))
	if err != nil {
		return nil, nil, err
	}
	names := []string{"crs-setup.conf"}
	for _, e := range entries {
		names = append(names, "rules/"+e.Name())
	}
	h := sha256.New()
	files := make(map[string]string)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		sum := sha256.Sum256(data)
		h.Write([]byte(name + "\x00"))
		h.Write(sum[:])
		if strings.HasSuffix(name, ".conf") {
			files[name] = string(data)
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != configir.WAFCatalogDigest {
		return nil, nil, fmt.Errorf("CRS files do not match %s", configir.WAFCatalogVersion)
	}
	return names[1:], files, nil
}

func categoryRules(dir string, sites []configir.Site) (string, error) {
	used := map[string]bool{}
	for _, site := range sites {
		if site.WAF == nil || len(site.WAF.Categories) == 0 {
			continue
		}
		if !configir.ValidID(site.ID) {
			return "", fmt.Errorf("invalid WAF site id %q", site.ID)
		}
		for cat := range site.WAF.Categories {
			if !slices.Contains(configir.WAFCategories, cat) {
				return "", fmt.Errorf("unknown WAF category %q", cat)
			}
			used[cat] = true
		}
	}
	if len(used) == 0 {
		return "Include " + dir + "/rules/*.conf", nil
	}
	names, files, err := catalogFiles(dir)
	if err != nil {
		return "", err
	}
	var rules, settings, markers strings.Builder
	for i, cat := range configir.WAFCategories {
		if !used[cat] {
			continue
		}
		// 901 has initialized the site's detection level. Each transaction
		// starts with the original score destinations for all four PLs.
		fmt.Fprintf(&settings, "SecAction \"id:%d,phase:1,pass,nolog,setvar:tx.ew_pl_%s=%%{tx.detection_paranoia_level}", 72000+i, cat)
		for pl := 1; pl <= 4; pl++ {
			fmt.Fprintf(&settings, ",setvar:tx.ew_%s_%d=inbound_anomaly_score_pl%d", cat, pl, pl)
		}
		settings.WriteString("\"\n")
		// Emit the observation before 949 can interrupt. Phase 1 hits must
		// also be visible if the body parser rejects in phase 2.
		for phase := 1; phase <= 2; phase++ {
			fmt.Fprintf(&markers, "SecRule TX:ew_observed_%s \"@gt 0\" \"id:%d,phase:%d,pass,t:none,log,msg:'Observed %s score %%{tx.ew_observed_%s}'\"\n", cat, 72010+2*i+phase-1, phase, cat, cat)
		}
	}
	for i, site := range sites {
		if site.WAF == nil || len(site.WAF.Categories) == 0 {
			continue
		}
		fmt.Fprintf(&settings, "SecRule REQUEST_HEADERS:%s \"@beginsWith %s;\" \"id:%d,phase:1,pass,nolog,t:none", WAFHeader, site.ID, 72100+i)
		for _, cat := range configir.WAFCategories {
			mode, ok := site.WAF.Categories[cat]
			if !ok {
				continue
			}
			switch mode {
			case "standard":
				fmt.Fprintf(&settings, ",setvar:tx.ew_pl_%s=1", cat)
			case "strict":
				// 949 ignores PL2 on a PL1 site. Route this category's
				// incremental contribution into a bucket it always counts.
				fmt.Fprintf(&settings, ",setvar:tx.ew_pl_%s=2,setvar:tx.ew_%s_2=inbound_anomaly_score_pl1", cat, cat)
			case "observe":
				for pl := 1; pl <= 4; pl++ {
					fmt.Fprintf(&settings, ",setvar:tx.ew_%s_%d=ew_observed_%s", cat, pl, cat)
				}
			default:
				return "", fmt.Errorf("invalid WAF category mode for %s", cat)
			}
		}
		settings.WriteString("\"\n")
	}
	for _, name := range names {
		src, ok := files[name]
		if !ok {
			continue
		}
		number, _ := strconv.Atoi(strings.Split(name, "-")[1])
		switch number {
		case 911:
			rules.WriteString(settings.String())
		case 949:
			rules.WriteString(markers.String())
		}
		cat := configir.WAFCategoryFiles[number]
		if !used[cat] {
			fmt.Fprintf(&rules, "Include %s/%s\n", dir, name)
			continue
		}
		// Only the gate operand and the setvar destination change. Keep
		// chain starters, targets, captures, IDs and severity macros intact.
		src = strings.ReplaceAll(src, "SecRule TX:DETECTION_PARANOIA_LEVEL ", "SecRule TX:EW_PL_"+cat+" ")
		src = strings.ReplaceAll(src, "@pmFromFile ", "@pmFromFile "+dir+"/rules/")
		for pl := 1; pl <= 4; pl++ {
			src = strings.ReplaceAll(src, fmt.Sprintf("setvar:'tx.inbound_anomaly_score_pl%d=+", pl),
				fmt.Sprintf("setvar:'tx.%%{tx.ew_%s_%d}=+", cat, pl))
		}
		rules.WriteString(src)
		rules.WriteByte('\n')
	}
	return strings.TrimSuffix(rules.String(), "\n"), nil
}

// WAFCategoryProbe loads the transformed rules, the connector's match
// variables and the deployed Lua module in a short-lived OpenResty process.
func WAFCategoryProbe(p Params, path string) ([]byte, error) {
	p = p.WithDefaults()
	if !safePath.MatchString(p.LuaDir) || !safePath.MatchString(p.Prefix) ||
		!safePath.MatchString(p.ModSecurityModule) || !safePath.MatchString(path) {
		return nil, fmt.Errorf("invalid WAF probe paths")
	}
	return []byte(fmt.Sprintf(`load_module %s;
pid %s/logs/waf-category-probe.pid;
error_log stderr notice;
events { worker_connections 16; }
http {
    modsecurity_rules_file %s;
    log_format probe '$modsecurity_triggered_rules $modsecurity_intervention';
    lua_package_path "%s/?.lua;;";
    init_by_lua_block {
        local waf = require("edgeweir.waf")
        assert(waf.catalog_version == "%s" and waf.category_hits)
        local ffi = require("ffi")
        ffi.cdef[[void *msc_init(void); const char *msc_who_am_i(void *); void msc_cleanup(void *);]]
        local m = ffi.C.msc_init()
        assert(m ~= nil)
        local version = ffi.string(ffi.C.msc_who_am_i(m))
        ffi.C.msc_cleanup(m)
        assert(version:find("ModSecurity v3.0.19 ", 1, true), version)
        io.stdout:write("edgeweir-ffi-ok\n")
        os.exit(0)
    }
}
`, p.ModSecurityModule, p.Prefix, path, p.LuaDir, configir.WAFCatalogVersion)), nil
}
