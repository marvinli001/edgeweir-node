package agent

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTierLatencyRound(t *testing.T) {
	for _, attempts := range [][]time.Duration{
		{-1, 20 * time.Millisecond, 5 * time.Millisecond},
		{20 * time.Millisecond, -1, 5 * time.Millisecond},
		{5 * time.Millisecond, 20 * time.Millisecond, -1},
		{-1, -1, -1},
	} {
		synctest.Test(t, func(t *testing.T) {
			calls, closed := 0, 0
			target := configir.TierLatencyTarget{ID: "origin", Host: "origin.example", Port: 443}
			result := measureTierTarget(context.Background(), func(ctx context.Context, host string, port uint32) (net.Conn, error) {
				if host != target.Host || port != target.Port {
					t.Fatal("probe used a different endpoint")
				}
				deadline, ok := ctx.Deadline()
				if !ok || deadline.Sub(time.Now()) != tierLatencyTimeout {
					t.Fatal("probe did not receive its own timeout")
				}
				delay := attempts[calls]
				calls++
				if delay < 0 {
					return nil, errors.New("synthetic connection timeout")
				}
				time.Sleep(delay)
				conn, peer := net.Pipe()
				peer.Close()
				return &tierProbeConn{Conn: conn, closed: &closed}, nil
			}, target)
			wantOK := attempts[0] >= 0 || attempts[1] >= 0 || attempts[2] >= 0
			if calls != 3 || result.Ok != wantOK || result.TargetId != target.ID {
				t.Fatalf("calls=%d result=%+v", calls, result)
			}
			if wantOK && (result.RttMs != 5 || closed != 2) {
				t.Fatalf("fastest success or connection cleanup lost: %+v, closed=%d", result, closed)
			}
			if !wantOK && (result.RttMs != 0 || closed != 0) {
				t.Fatalf("failed round reported a latency: %+v", result)
			}
		})
	}
}

type tierProbeConn struct {
	net.Conn
	closed *int
}

func (c *tierProbeConn) Close() error {
	*c.closed++
	return c.Conn.Close()
}

func TestTierLatencyReportEndpointAndExpiry(t *testing.T) {
	now := time.Now()
	target := configir.TierLatencyTarget{ID: "origin", Host: "old.example", Port: 443}
	var results tierLatencies
	result := &nodev1.TierLatency{TargetId: target.ID, Ok: true, RttMs: 12, MeasuredAt: timestamppb.New(now)}
	results.set(target, result)
	if got := results.report([]configir.TierLatencyTarget{target}, now); len(got) != 1 || got[0] != result {
		t.Fatalf("current measurement missing: %v", got)
	}
	for _, changed := range []configir.TierLatencyTarget{
		{ID: target.ID, Host: "new.example", Port: target.Port},
		{ID: target.ID, Host: target.Host, Port: 8443},
		{ID: "new-id", Host: target.Host, Port: target.Port},
	} {
		if got := results.report([]configir.TierLatencyTarget{changed}, now); len(got) != 0 {
			t.Fatalf("old endpoint measurement reused for %+v: %v", changed, got)
		}
	}
	if got := results.report([]configir.TierLatencyTarget{target}, now.Add(tierLatencyMaxAge+time.Nanosecond)); len(got) != 0 {
		t.Fatalf("expired measurement reported: %v", got)
	}
}

func TestTierLatencyReplacesPreviousRound(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	a := &Agent{plan: &configir.Plan{OriginAllowedCIDRs: []string{"127.0.0.0/8"}}}
	port := uint32(listener.Addr().(*net.TCPAddr).Port)
	for round := range 100 {
		target := configir.TierLatencyTarget{ID: "origin-" + strconv.Itoa(round), Host: "127.0.0.1", Port: port}
		a.measureTierTargets(context.Background(), []configir.TierLatencyTarget{target})
		got := a.tierLatency.report([]configir.TierLatencyTarget{target}, time.Now())
		if len(a.tierLatency.results) != 1 || len(got) != 1 || !got[0].Ok {
			t.Fatalf("round %d retained targets or lost current result: %v", round, got)
		}
	}
	a.measureTierTargets(context.Background(), nil)
	if len(a.tierLatency.results) != 0 {
		t.Fatal("removing all targets retained the previous round")
	}
}
