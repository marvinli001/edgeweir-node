package agent

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	"github.com/quic-go/quic-go"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Keep the transport alive after stopping accepts until the last association drains.
type quicServer struct {
	*quic.Listener
	transport *quic.Transport
	socket    net.PacketConn
	active    sync.WaitGroup
}

func quicOptions() *quic.Config {
	return &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, MaxIdleTimeout: 24 * time.Hour}
}
func listenQUIC(addr string, cfg *tls.Config) (*quicServer, error) {
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	t := &quic.Transport{Conn: c}
	l, err := t.Listen(cfg, quicOptions())
	if err != nil {
		t.Close()
		c.Close()
		return nil, err
	}
	return &quicServer{Listener: l, transport: t, socket: c}, nil
}
func (l *quicServer) finish() { l.active.Wait(); l.transport.Close(); l.socket.Close() }
func (g *l4Gateway) acceptQUIC(l *quicServer) {
	defer l.finish()
	for {
		q, err := l.Accept(context.Background())
		if err != nil {
			return
		}
		l.active.Add(1)
		go func() {
			defer l.active.Done()
			defer q.CloseWithError(0, "")
			ctx, cancel := context.WithTimeout(q.Context(), 5*time.Second)
			defer cancel()
			s, e := q.AcceptStream(ctx)
			if e != nil {
				return
			}
			s.SetDeadline(time.Now().Add(5 * time.Second))
			r, e := readHop(s)
			if e != nil || r.Protocol != "udp" {
				return
			}
			p := g.live.Load()
			a, o, ok := p.authorize(r, nodePeer(q.ConnectionState().TLS), false)
			if !ok {
				return
			}
			up, e := p.origin(ctx, r, o)
			if e != nil {
				return
			}
			defer up.Close()
			if _, e = s.Write([]byte("+")); e != nil {
				return
			}
			g.exchange(a, r, nil, up, q)
		}()
	}
}

type udpKey struct {
	app, source string
	upload      bool
}
type udpBucket struct {
	credit     float64
	last, full time.Time
}

func (g *l4Gateway) allowPacket(key udpKey, n int, rate, burst uint32, now time.Time) bool {
	if rate == 0 {
		return true
	}
	if burst == 0 {
		burst = rate
	}
	if n > int(burst) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.buckets == nil {
		g.buckets = map[udpKey]udpBucket{}
	}
	b, ok := g.buckets[key]
	if !ok {
		if len(g.buckets) >= 65536 {
			return false
		}
		b.credit = float64(burst)
	} else {
		b.credit = min(float64(burst), b.credit+now.Sub(b.last).Seconds()*float64(rate))
	}
	if b.credit < float64(n) {
		return false
	}
	b.credit -= float64(n)
	b.last = now
	b.full = now.Add(time.Duration((float64(burst) - b.credit) * float64(time.Second) / float64(rate)))
	g.buckets[key] = b
	return true
}

// Only the local, permission-restricted control socket can create an association.
// nginx keeps the same upstream socket for the lifetime of one UDP session.
func (g *l4Gateway) bridgeUDP(ctx context.Context, control net.Conn, p *hopPlan, a configir.L4App, o configir.L4Origin, r hopRequest) {
	ip, err := netip.ParseAddr(r.Source)
	if err != nil {
		return
	}
	r.Source = ip.Unmap().String()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer local.Close()
	var q *quic.Conn
	if a.Hop != nil {
		for i, v := range a.Hop.Peers {
			if v.Id == p.id {
				continue
			}
			cfg := p.tls.Clone()
			cfg.ServerName = v.Id
			attempt, stop := hopAttempt(ctx, len(a.Hop.Peers)-i, a.Hop.DirectAllowed)
			conn, e := quic.DialAddr(attempt, net.JoinHostPort(v.Address, strconv.Itoa(int(a.Hop.Port))), cfg, quicOptions())
			if e != nil {
				stop()
				continue
			}
			s, e := conn.OpenStreamSync(attempt)
			deadline, _ := attempt.Deadline()
			stop()
			if e == nil && nodePeer(conn.ConnectionState().TLS) == v.Id {
				s.SetDeadline(deadline)
				if sendHop(s, r) == nil {
					q = conn
					break
				}
			}
			conn.CloseWithError(0, "")
		}
		if q == nil {
			g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.RelayFailures++ })
			if !a.Hop.DirectAllowed {
				return
			}
		} else {
			defer q.CloseWithError(0, "")
		}
	}
	var up net.Conn
	if q == nil {
		up, err = p.origin(ctx, r, o)
		if err != nil {
			return
		}
		defer up.Close()
		if a.Hop != nil {
			g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.DirectFallbacks++ })
		}
	}
	if _, err = fmt.Fprintf(control, "%d\n", local.LocalAddr().(*net.UDPAddr).Port); err != nil {
		return
	}
	control.Close()
	g.exchange(a, r, local, up, q)
}

// One QUIC connection per association, one DATAGRAM per packet. No stream
// fallback, reassembly or path changes after acknowledgement.
func (g *l4Gateway) exchange(a configir.L4App, r hopRequest, local *net.UDPConn, up net.Conn, q *quic.Conn) {
	var client netip.AddrPort
	idle := time.Duration(a.IdleTimeout) * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if q != nil {
		stop := context.AfterFunc(q.Context(), cancel)
		defer stop()
	}
	type packet struct {
		b      []byte
		from   netip.AddrPort
		upload bool
	}
	packets := make(chan packet, 8)
	for _, upload := range []bool{true, false} {
		go func() {
			defer cancel()
			buf := make([]byte, 65536)
			for {
				var data []byte
				var from netip.AddrPort
				var err error
				var n int
				switch {
				case upload && local != nil:
					n, from, err = local.ReadFromUDPAddrPort(buf)
					data = buf[:n]
				case !upload && up != nil:
					n, err = up.Read(buf)
					data = buf[:n]
				default:
					data, err = q.ReceiveDatagram(ctx)
				}
				if err != nil {
					return
				}
				select {
				case packets <- packet{slices.Clone(data), from, upload}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		case d := <-packets:
			if local != nil && d.upload {
				if !client.IsValid() {
					client = d.from
				}
				if d.from != client {
					continue
				}
			}
			if local != nil && !d.upload && !client.IsValid() {
				continue
			}
			timer.Reset(idle)
			if local != nil {
				b := a.Bandwidth
				if p := g.live.Load(); p != nil && p.table != nil {
					for _, current := range p.table.Apps {
						if current.ID == a.ID {
							b = current.Bandwidth
							break
						}
					}
				}
				rate, burst := b.GetDownloadBytesPerSecond(), b.GetDownloadBurst()
				if d.upload {
					rate, burst = b.GetUploadBytesPerSecond(), b.GetUploadBurst()
				}
				if !g.allowPacket(udpKey{a.ID, r.Source, d.upload}, len(d.b), rate, burst, time.Now()) {
					g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.UdpDrops++ })
					continue
				}
			}
			var err error
			switch {
			case d.upload && up != nil:
				_, err = up.Write(d.b)
			case !d.upload && local != nil:
				_, err = local.WriteToUDPAddrPort(d.b, client)
			default:
				if len(d.b) > 1150 || q.SendDatagram(d.b) != nil {
					g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.UdpDrops++ })
					continue
				}
			}
			if err != nil {
				return
			}
			if local == nil {
				g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.RelayBytes += uint64(len(d.b)) })
			}
		}
	}
}
