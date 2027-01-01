package agent

import (
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"strings"
	"testing"
)

func TestDefenseSnapshot(t *testing.T) {
	const site = "30949499-f6e5-4714-96f5-e2edcb397011"
	const rev = "30949499-f6e5-4714-96f5-e2edcb397012"
	cfg := &nodev1.NodeConfig{Revision: 5, Sites: []*nodev1.Site{{Id: site}}}
	msg := &nodev1.GetDefenseResponse{Rules: []*nodev1.DefenseRule{{SiteId: site, ConfigRevision: 5, Revision: rev, Epoch: strings.Repeat("a", 64), Path: "/", Dimension: "path", Methods: []string{"GET"}}}}
	for _, tc := range []struct {
		owner, rev string
		end        int64
		ok         bool
	}{{"defense", rev, 101, true}, {"defense", rev, 100, false}, {"manual", rev, 105, false}, {"defense", "old", 105, false}, {"defense", rev, 2000, false}} {
		msg.Actions = []*nodev1.DefenseAction{{Id: site, Owner: tc.owner, SiteId: site, Revision: tc.rev, ExpiresUnix: tc.end, Value: "/hot"}}
		rules, ids := defenseRules(msg, cfg, "boot", 100)
		if (len(ids) == 1) != tc.ok || (rules[site].Actions["/hot"] > 0) != tc.ok {
			t.Fatalf("wrong action acceptance %+v", tc)
		}
	}
	if len(DefenseFeatures("../../lua")) != 1 || len(DefenseFeatures(t.TempDir())) != 0 {
		t.Fatal("incorrect defense capability")
	}
}
