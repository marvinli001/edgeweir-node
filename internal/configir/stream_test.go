package configir

import (
	"testing"

	"google.golang.org/protobuf/proto"

	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func TestStreamAdmission(t *testing.T) {
	s := site("s", "chat.test")
	cfg := &nodev1.NodeConfig{Sites: []*nodev1.Site{s}, RequiredFeatures: []string{FeatureStreamPolicies}}
	p := &nodev1.StreamPolicy{Host: "chat.test", Methods: []string{"POST"}, PathPrefix: "/chat", IdleTimeoutSeconds: 300, RequestBuffering: true, BypassCache: true}
	s.OriginPool.StreamPolicies = []*nodev1.StreamPolicy{p}
	plan, err := Build(cfg, Options{})
	if err != nil || len(plan.Sites[0].StreamPolicies) != 1 {
		t.Fatalf("missing policy: %v", err)
	}
	for name, mutate := range map[string]func(*nodev1.StreamPolicy){
		"unbound":   func(r *nodev1.StreamPolicy) { r.Host = "other.test" },
		"reserved":  func(r *nodev1.StreamPolicy) { r.PathPrefix = "/.edgeweir/private" },
		"cache":     func(r *nodev1.StreamPolicy) { r.BypassCache = false },
		"ambiguous": func(r *nodev1.StreamPolicy) { r.Path = "/chat" },
		"timeout":   func(r *nodev1.StreamPolicy) { r.IdleTimeoutSeconds = 14 },
		"methods":   func(r *nodev1.StreamPolicy) { r.Methods = []string{"POST", "POST"} },
	} {
		r := proto.Clone(p).(*nodev1.StreamPolicy)
		mutate(r)
		s.OriginPool.StreamPolicies = []*nodev1.StreamPolicy{r}
		if _, err := Build(cfg, Options{}); err == nil {
			t.Error("accepted", name)
		}
	}
	s.OriginPool.StreamPolicies = []*nodev1.StreamPolicy{p, p}
	if _, err := Build(cfg, Options{}); err == nil {
		t.Error("accepted overlapping policies")
	}
	s.OriginPool.StreamPolicies = []*nodev1.StreamPolicy{p}
	p.RequestBuffering = false
	if validStreams(s, &Site{WAF: &WAF{RequestBodyLimit: 1024}}, nil) {
		t.Error("accepted WAF body read with streaming upload")
	}
}
