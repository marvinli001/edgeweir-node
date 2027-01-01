package extension

import "testing"

func TestCacheOnly(t *testing.T) {
	for _, header := range []string{"Example-Load-Tags", "Cookie", "X-Edgeweir-Tags"} {
		_, err := ParseManifest(scopeManifest(t, func(m map[string]any) {
			delete(m, "scope")
			m["hooks"] = []string{"cache_check"}
			m["requires"] = map[string]int{"lua_api": 2}
			m["capabilities"] = []string{"cache_only"}
			m["cache_only"] = map[string]string{"header": header, "member": "read-local-v1"}
		}))
		if (err == nil) != (header == "Example-Load-Tags") {
			t.Errorf("%s: %v", header, err)
		}
	}
}
