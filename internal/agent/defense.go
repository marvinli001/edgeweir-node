package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/marvinli001/edgeweir-node/internal/bans"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

func DefenseFeatures(dir string) []string {
	if dir == "" {
		return nil
	}
	for _, file := range []string{"defense", "control", "router", "tls"} {
		b, err := os.ReadFile(filepath.Join(dir, "edgeweir", file+".lua"))
		if err != nil || !bytes.Contains(b, []byte("edgeweir.defense")) {
			return nil
		}
	}
	return []string{"defense-v1"}
}

func defenseRules(msg *nodev1.GetDefenseResponse, cfg *nodev1.NodeConfig, boot string, now int64) (map[string]*dataplane.DefenseRule, []string) {
	rules := map[string]*dataplane.DefenseRule{}
	sites := map[string]bool{}
	for _, s := range cfg.GetSites() {
		sites[s.Id] = true
	}
	for _, r := range msg.Rules {
		if !sites[r.SiteId] || !bans.ValidID(r.Revision) || len(r.Epoch) != 64 || !strings.HasPrefix(r.Path, "/") || r.ConfigRevision != cfg.GetRevision() || !slices.Contains([]string{"ip", "path", "subnet", "asn", "ja4"}, r.Dimension) {
			continue
		}
		methods := map[string]bool{}
		for _, v := range r.Methods {
			methods[v] = true
		}
		rules[r.SiteId] = &dataplane.DefenseRule{Revision: r.Revision, Boot: boot, Epoch: r.Epoch, Dimension: r.Dimension, Host: r.Host, Path: r.Path, Prefix: r.Prefix, Methods: methods, Actions: map[string]int64{}}
	}
	var applied []string
	for _, act := range msg.Actions {
		r := rules[act.SiteId]
		if r == nil || act.Owner != "defense" || r.Revision != act.Revision || act.Value == "" || len(act.Value) > 256 || !bans.ValidID(act.Id) || act.ExpiresUnix <= now || act.ExpiresUnix > now+1800 || len(r.Actions) >= 32 {
			continue
		}
		r.Actions[act.Value] = act.ExpiresUnix
		applied = append(applied, act.Id)
	}
	return rules, applied
}

type defensePlane interface {
	PutDefense(context.Context, uint64, map[string]*dataplane.DefenseRule) (uint64, error)
	DefenseBucket(context.Context, string, int64) (dataplane.DefenseBucket, error)
	ListBans(context.Context) (*dataplane.BanStatus, []dataplane.BanEntry, error)
}

// Buckets have a five-second delivery deadline. Nothing in this bounded
// queue can hold up billing, heartbeats or the snapshot reader.
func (a *Agent) defenseLoop(ctx context.Context) {
	dp, ok := a.dp.(defensePlane)
	if !ok || !slices.Contains(a.moduleFeatures, "defense-v1") {
		return
	}
	boot := fmt.Sprintf("%x", rand.Text())
	queue := make(chan *nodev1.ReportDefenseRequest, 8)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for r := range queue {
			for ctx.Err() == nil && time.Now().Unix() < r.StartUnix+10 {
				r.SentUnix = time.Now().Unix()
				call, cancel := context.WithTimeout(ctx, time.Second)
				_, err := a.channel.Client().ReportDefense(call, connect.NewRequest(r))
				cancel()
				if err == nil {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
	}()
	defer func() { close(queue); <-stopped }()
	var generation, seq uint64
	var last int64
	var rules map[string]*dataplane.DefenseRule
	var applied []string
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now().Unix()
		start := now - now%5 - 5
		if start > last {
			last = start
			rev := a.appliedRevision()
			for id, r := range rules {
				call, cancel := context.WithTimeout(ctx, time.Second)
				b, err := dp.DefenseBucket(call, id, start)
				cancel()
				if err != nil || b.Revision != r.Revision || b.Epoch != r.Epoch {
					continue
				}
				seq++
				req := &nodev1.ReportDefenseRequest{SiteId: id, Revision: b.Revision, Epoch: b.Epoch, BootId: boot, Sequence: seq, StartUnix: start, Counts: b.Counts, Missing: b.Missing, Complete: b.Complete, Overflow: b.Overflow, ConfigRevision: rev}
				select {
				case queue <- req:
				default:
					a.log.Warn("defense bucket queue full")
				}
			}
		}
		call, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		resp, err := a.channel.Client().GetDefense(call, connect.NewRequest(&nodev1.GetDefenseRequest{AppliedIds: applied}))
		cancel()
		if err != nil {
			if connect.CodeOf(err) == connect.CodeUnimplemented {
				time.Sleep(time.Second * 3)
			}
			continue
		}
		msg := resp.Msg
		now = time.Now().Unix()
		if msg.Generation <= generation || msg.ServerUnix < now-2 || msg.ServerUnix > now+2 {
			continue
		}
		next, ids := defenseRules(msg, a.appliedConfig(), boot, now)
		call, cancel = context.WithTimeout(ctx, time.Second)
		ack, err := dp.PutDefense(call, msg.Generation, next)
		cancel()
		if err != nil || ack != msg.Generation {
			applied = nil
			continue
		}
		rules, applied, generation = next, ids, ack
		if len(rules) > 0 {
			call, cancel = context.WithTimeout(ctx, time.Second)
			_, list, err := dp.ListBans(call)
			cancel()
			if err == nil {
				for _, b := range list {
					if rules[b.SiteID] != nil && b.Kind == "c" && len(applied) < 4096 {
						applied = append(applied, b.ID)
					}
				}
			}
		}
	}
}
