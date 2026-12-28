package agent_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/agent"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	"github.com/marvinli001/edgeweir-node/internal/enroll"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/hostinfo"
	"github.com/marvinli001/edgeweir-node/internal/testutil/fakeconsole"
	"github.com/marvinli001/edgeweir-node/internal/testutil/fakedataplane"
)

func TestReloadMemoryAgentConvergesWithHeartbeats(t *testing.T) {
	for _, phase := range []string{"precheck", "activate"} {
		t.Run(phase, func(t *testing.T) {
			console, err := fakeconsole.New(fakeconsole.Options{
				NodeID: "node-memory", ClusterID: "cl-memory", ReportInterval: 1, KeepaliveInterval: 200 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			srv := console.StartTLS(t)
			root := t.TempDir()
			h := &harness{t: t, console: console, url: srv.URL, stateDir: filepath.Join(root, "state"), root: root}
			config := func(port uint32, version uint64, rotate bool) *nodev1.NodeConfig {
				key, previous := "ticket-a", ""
				if rotate {
					key, previous = "ticket-b", "ticket-a"
				}
				cfg := ticketConfig("", key, previous)
				cfg.Sites = []*nodev1.Site{s3Site("site-a", "synthetic.test", "cred-a", version)}
				cfg.Listeners[0].Port = port
				return cfg
			}
			credential := func(version uint64) {
				console.SetCredential(&nodev1.OriginCredential{
					Id: "cred-a", Version: version, AccessKeyId: "synthetic-access",
					SecretAccessKey: fmt.Sprintf("synthetic-secret-%d", version),
				})
			}
			credential(1)
			console.SetSessionTicketKey("ticket-a", ticketSecret("ticket-a"))
			console.SetSessionTicketKey("ticket-b", ticketSecret("ticket-b"))
			rev1 := console.Publish(config(80, 1, false))
			dp := fakedataplane.Start(t)
			cfg := h.agentConfig(dp.Socket)
			cfg.PollInterval = 50 * time.Millisecond
			eng := newFakeEngine()
			eng.confPath, eng.dp = cfg.ConfPath, dp
			a := agent.New(cfg, eng, dataplane.NewClient(dp.Socket), testLogger(t))
			var recovered atomic.Bool
			var reads atomic.Int64
			agent.ConfigureReloadMemoryForTest(a, func() hostinfo.ReloadMemory {
				available := uint64(0)
				n := reads.Add(1)
				if recovered.Load() || phase == "activate" && n == 1 {
					available = 256 << 20
				}
				return hostinfo.ReloadMemory{Total: 940 << 20, Available: available, Complete: true}
			}, false)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- a.Run(ctx) }()
			t.Cleanup(func() {
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(15 * time.Second):
					t.Error("agent did not stop")
				}
			})
			console.AddToken("memory-token")
			if _, err := enroll.Run(ctx, enroll.Options{
				ServerURL: srv.URL, Token: "memory-token", CASHA256: console.CA.Pin(), StateDir: h.stateDir, Logger: testLogger(t),
			}); err != nil {
				t.Fatal(err)
			}
			eventually(t, "first configuration despite low RAM", statusWith(console, rev1, nodev1.ApplyState_APPLY_STATE_APPLIED))
			eventually(t, "healthy LKG", func() bool { return console.LastStatus().GetDataPlaneHealthy() })
			old, err := os.ReadFile(cfg.ConfPath)
			if err != nil {
				t.Fatal(err)
			}
			tests, reloads, _ := eng.counts()
			credential(2)
			rev2 := console.Publish(config(81, 2, true))
			eventually(t, "RAM deferral reported", func() bool {
				status := console.LastStatus()
				return status.GetAppliedRevision() == rev1 && status.GetState() == nodev1.ApplyState_APPLY_STATE_FAILED &&
					strings.Contains(status.GetMessage(), "RAM guard")
			})
			// The heartbeat can arrive before the deferred .next cleanup has run.
			agent.ConfigureReloadMemoryForTest(a, nil, false)
			file, _ := os.ReadFile(cfg.ConfPath)
			if !bytes.Equal(file, old) || dp.Table().Revision != rev1 {
				t.Fatal("deferral replaced the live configuration")
			}
			if _, err := os.Stat(cfg.ConfPath + ".next"); !os.IsNotExist(err) {
				t.Fatal("candidate survived deferral")
			}
			eventually(t, "credentials restored before next retry", func() bool {
				raw, _ := os.ReadFile(filepath.Join(cfg.StateDir, "credentials.json"))
				return bytes.Contains(raw, []byte("synthetic-secret-1")) && !bytes.Contains(raw, []byte("synthetic-secret-2"))
			})
			lines, off := ticketLines(t, cfg.ConfPath)
			if off || len(lines) != 1 || !strings.Contains(lines[0], "ticket-a") {
				t.Fatal("deferral changed the active TLS ticket keys")
			}
			beats := len(console.Statuses())
			eventually(t, "heartbeats continue during deferral", func() bool { return len(console.Statuses()) >= beats+2 })
			expectedTests := tests
			if phase == "activate" {
				expectedTests++
			}
			if n, r, _ := eng.counts(); n != expectedTests || r != reloads {
				t.Fatalf("precheck or HUP storm: tests %d -> %d, reloads %d -> %d", tests, n, reloads, r)
			}
			credential(3)
			rev3 := console.Publish(config(82, 3, true))
			eventually(t, "latest revision replaces pending revision", func() bool {
				return strings.Contains(console.LastStatus().GetMessage(), fmt.Sprintf("revision %d not applied", rev3))
			})
			recovered.Store(true)
			agent.ConfigureReloadMemoryForTest(a, nil, true)
			eventually(t, "latest revision converges", statusWith(console, rev3, nodev1.ApplyState_APPLY_STATE_APPLIED))
			if _, r, _ := eng.counts(); r != reloads+1 || dp.Table().Revision != rev3 {
				t.Fatal("recovery reloaded an obsolete revision")
			}
			for _, status := range console.Statuses() {
				if status.GetAppliedRevision() == rev2 {
					t.Fatal("deferred revision was reported as applied")
				}
			}
		})
	}
}
