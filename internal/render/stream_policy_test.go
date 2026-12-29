package render

import (
	"strings"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func TestStreamProxyLocations(t *testing.T) {
	s := contentSite("s", "chat.test")
	for _, method := range []string{"GET", "POST", "PUT"} {
		s.OriginPool.StreamPolicies = append(s.OriginPool.StreamPolicies, &nodev1.StreamPolicy{
			Host: "chat.test", Methods: []string{method}, PathPrefix: "/", IdleTimeoutSeconds: 120,
			RequestBuffering: method == "GET", ResponseBuffering: method == "PUT", BypassCache: true,
		})
	}
	conf := renderConfig(t, &nodev1.NodeConfig{Sites: []*nodev1.Site{s}, RequiredFeatures: []string{configir.FeatureStreamPolicies}}, configir.Options{})
	for _, hop := range []string{"stream", "origin"} {
		for _, mode := range []string{"response", "duplex", "upload"} {
			name := "location @edgeweir_" + hop + "_" + mode
			_, rest, ok := strings.Cut(conf, name)
			block, _, _ := strings.Cut(rest, "\n        }")
			if !ok || strings.Contains(block, "slice 1m") || strings.Contains(block, "proxy_cache ") ||
				!strings.Contains(block, "proxy_next_upstream off;") || !strings.Contains(block, "X-Accel-Buffering") ||
				strings.Contains(block, "proxy_request_buffering off;") != (mode != "response") ||
				strings.Contains(block, "proxy_buffering off;") != (mode != "upload") {
				t.Errorf("incorrect %s", name)
			}
		}
	}
}
