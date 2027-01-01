package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	"github.com/marvinli001/edgeweir-node/internal/identity"
)

const hopALPN = "edgeweir-l4/1"

type l4Gateway struct {
	live       atomic.Pointer[hopPlan]
	local, tcp net.Listener
	udp        *quicServer
	port       uint32
	mu         sync.Mutex
	stats      map[hopMinute]*dataplane.L4MinuteStats
	buckets    map[udpKey]udpBucket
}
type hopMinute struct {
	app    string
	minute int64
}
type hopPlan struct {
	id     string
	table  *dataplane.L4Table
	tls    *tls.Config
	policy configir.AddressPolicy
}
type hopRequest struct {
	App, Origin, Hash, Protocol, Source string
	Port                                uint32
	Revision                            uint64 `json:"revision,string"`
}

func (g *l4Gateway) close() {
	g.live.Store(nil)
	if g.local != nil {
		g.local.Close()
		g.local = nil
	}
	if g.tcp != nil {
		g.tcp.Close()
		g.tcp = nil
	}
	if g.udp != nil {
		g.udp.Close()
		g.udp = nil
	}
}

func (g *l4Gateway) count(app string, add func(*dataplane.L4MinuteStats)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := hopMinute{app, time.Now().Unix() / 60 * 60}
	if g.stats == nil {
		g.stats = map[hopMinute]*dataplane.L4MinuteStats{}
	}
	if g.stats[key] == nil {
		g.stats[key] = &dataplane.L4MinuteStats{Minute: key.minute, AppID: app}
	}
	add(g.stats[key])
}
func (g *l4Gateway) drain(all bool) (out []dataplane.L4MinuteStats) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, b := range g.buckets {
		if time.Now().After(b.full) {
			delete(g.buckets, key)
		}
	}
	for key, s := range g.stats {
		if all || key.minute < time.Now().Unix()/60*60 {
			out = append(out, *s)
			delete(g.stats, key)
		}
	}
	return
}

func loadHopTLS(dir string) (*tls.Config, error) {
	store := identity.Store{Dir: dir}
	pair, err := tls.LoadX509KeyPair(store.Path(identity.CertFile), store.Path(identity.KeyFile))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(store.Path(identity.CAFile))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid node CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{hopALPN}, Certificates: []tls.Certificate{pair}, RootCAs: pool, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true}, nil
}

// Stage every new listener before flipping the plan. A removed listener stops
// accepting sessions, but existing sessions own their authenticated paths.
func (a *Agent) stageL4Gateway(t *dataplane.L4Table) (func(bool), error) {
	g := &a.hops
	p := &hopPlan{table: t}
	var local, tcp, udp, secure bool
	var port uint32
	if t != nil {
		p.policy, _, _ = configir.NewAddressPolicy(t.OriginAllowedCIDRs)
		for _, app := range t.Apps {
			if app.Protocol == "udp" && app.Bandwidth != nil {
				local = true
			}
			if app.Hop == nil {
				continue
			}
			if p.id == "" {
				p.id = a.selfID()
			}
			local, secure = true, true
			port = app.Hop.Port
			for _, peer := range app.Hop.Peers {
				if peer.Id == p.id {
					if app.Protocol == "udp" {
						udp = true
					} else {
						tcp = true
					}
				}
			}
		}
	}
	if secure {
		cfg, err := loadHopTLS(a.cfg.StateDir)
		if err != nil {
			return nil, err
		}
		p.tls = cfg
	}
	return g.stage(p, a.cfg.Render.WithDefaults().L4Socket+".hop", a.cfg.Render.User, port, local, tcp, udp)
}
func (g *l4Gateway) stage(p *hopPlan, path, user string, port uint32, local, tcp, udp bool) (func(bool), error) {
	var l, s net.Listener
	var u *quicServer
	var err error
	cleanup := func() {
		if l != nil {
			l.Close()
		}
		if s != nil {
			s.Close()
		}
		if u != nil {
			u.Close()
			u.finish()
		}
	}
	if local && g.local == nil {
		if info, statErr := os.Lstat(path); statErr == nil {
			if info.Mode()&os.ModeSocket == 0 {
				return nil, errors.New("relay control path is not a socket")
			}
			if err = os.Remove(path); err != nil {
				return nil, err
			}
		}
		l, err = net.Listen("unix", path)
		if err != nil {
			return nil, err
		}
		if err = os.Chmod(path, 0600); err == nil {
			err = chownToUser(user, path)
		}
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	addr := fmt.Sprintf(":%d", port)
	if tcp && (g.tcp == nil || g.port != port) {
		s, err = net.Listen("tcp", addr)
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	if udp && (g.udp == nil || g.port != port) {
		cfg := p.tls.Clone()
		cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			current := g.live.Load()
			if current == nil || current.tls == nil {
				return nil, net.ErrClosed
			}
			return current.tls, nil
		}
		u, err = listenQUIC(addr, cfg)
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	return func(commit bool) {
		if !commit {
			cleanup()
			return
		}
		g.live.Store(p)
		if g.local != nil && !local {
			g.local.Close()
			g.local = nil
		}
		if g.tcp != nil && (!tcp || g.port != port) {
			g.tcp.Close()
			g.tcp = nil
		}
		if g.udp != nil && (!udp || g.port != port) {
			g.udp.Close()
			g.udp = nil
		}
		g.port = port
		if l != nil {
			g.local = l
			go g.accept(l, true)
		}
		if s != nil {
			g.tcp = s
			go g.accept(s, false)
		}
		if u != nil {
			g.udp = u
			go g.acceptQUIC(u)
		}
	}, nil
}

func nodePeer(cs tls.ConnectionState) string {
	if cs.NegotiatedProtocol != hopALPN || len(cs.VerifiedChains) == 0 {
		return ""
	}
	c := cs.PeerCertificates[0]
	if !slices.Equal(c.Subject.Organization, []string{"Edgeweir Node"}) || c.VerifyHostname(c.Subject.CommonName) != nil {
		return ""
	}
	return c.Subject.CommonName
}
func (p *hopPlan) authorize(r hopRequest, peer string, local bool) (configir.L4App, configir.L4Origin, bool) {
	if p != nil && p.table != nil && p.table.Revision == r.Revision && r.Hash == p.table.ContentHash {
		for _, a := range p.table.Apps {
			if r.App != a.ID || a.Protocol != r.Protocol || r.Port < a.Port || r.Port > a.LastPort() {
				continue
			}
			if !local {
				if a.Hop == nil || peer == "" || peer == p.id || !slices.Contains(a.Hop.ClientIds, peer) {
					break
				}
				allowed := false
				for _, v := range a.Hop.Peers {
					if v.Id == p.id {
						allowed = true
					}
				}
				if !allowed {
					break
				}
			} else if a.Hop == nil && (a.Bandwidth == nil || a.Protocol != "udp") {
				break
			}
			for _, o := range a.Origins {
				if o.ID == r.Origin && !o.Forbidden {
					return a, o, true
				}
			}
		}
	}
	return configir.L4App{}, configir.L4Origin{}, false
}
func (p *hopPlan) origin(ctx context.Context, r hopRequest, o configir.L4Origin) (net.Conn, error) {
	port := o.Port
	if port == 0 {
		port = r.Port
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", o.Address)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if p.policy.Forbidden(ip) {
			continue
		}
		return (&net.Dialer{}).DialContext(ctx, r.Protocol, netip.AddrPortFrom(ip, uint16(port)).String())
	}
	return nil, errors.New("origin address denied")
}

func readHop(rd io.Reader) (r hopRequest, err error) {
	// No payload is sent until the one-byte acknowledgement.
	b, err := bufio.NewReaderSize(rd, 2048).ReadSlice('\n')
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	return
}
func sendHop(rw io.ReadWriter, r hopRequest) error {
	if err := json.NewEncoder(rw).Encode(r); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(rw, ack[:]); err != nil {
		return err
	}
	if ack[0] != '+' {
		return errors.New("relay refused")
	}
	return nil
}
func (g *l4Gateway) accept(l net.Listener, local bool) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go g.serveHop(c, local)
	}
}

// Split the remaining connect time across untried paths. A peer that
// accepts a socket but stalls the handshake must not consume the fallback.
func hopAttempt(ctx context.Context, remaining int, direct bool) (context.Context, context.CancelFunc) {
	if direct {
		remaining++
	}
	end, _ := ctx.Deadline()
	return context.WithTimeout(ctx, time.Until(end)/time.Duration(remaining))
}

func (g *l4Gateway) serveHop(c net.Conn, local bool) {
	defer c.Close()
	p := g.live.Load()
	if p == nil {
		return
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	peer := ""
	if !local {
		if p.tls == nil {
			return
		}
		s := tls.Server(c, p.tls)
		if s.Handshake() != nil {
			return
		}
		peer = nodePeer(s.ConnectionState())
		c = s
	}
	r, err := readHop(c)
	if err != nil || (!local && r.Protocol != "tcp") || g.live.Load() != p {
		return
	}
	a, o, ok := p.authorize(r, peer, local)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(a.ConnectTimeoutMS)*time.Millisecond)
	defer cancel()
	end, _ := ctx.Deadline()
	c.SetDeadline(end)
	if r.Protocol == "udp" {
		g.bridgeUDP(ctx, c, p, a, o, r)
		return
	}
	var up net.Conn
	if local {
		for i, v := range a.Hop.Peers {
			if v.Id == p.id {
				continue
			}
			cfg := p.tls.Clone()
			cfg.ServerName = v.Id
			attempt, stop := hopAttempt(ctx, len(a.Hop.Peers)-i, a.Hop.DirectAllowed)
			deadline, _ := attempt.Deadline()
			conn, e := (&tls.Dialer{Config: cfg}).DialContext(attempt, "tcp", net.JoinHostPort(v.Address, strconv.Itoa(int(a.Hop.Port))))
			stop()
			if e != nil {
				continue
			}
			conn.SetDeadline(deadline)
			if nodePeer(conn.(*tls.Conn).ConnectionState()) == v.Id && sendHop(conn, r) == nil {
				up = conn
				break
			}
			conn.Close()
		}
		if up == nil {
			g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.RelayFailures++ })
			if !a.Hop.DirectAllowed {
				return
			}
		}
	}
	if up == nil {
		up, err = p.origin(ctx, r, o)
		if err != nil {
			return
		}
		if local {
			g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.DirectFallbacks++ })
		}
	}
	defer up.Close()
	if _, err = c.Write([]byte("+")); err != nil {
		return
	}
	idle := time.Duration(a.IdleTimeout) * time.Second
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 32768)
		for {
			until := time.Now().Add(idle)
			src.SetDeadline(until)
			dst.SetDeadline(until)
			n, e := src.Read(buf)
			if n > 0 {
				m, w := dst.Write(buf[:n])
				if !local {
					g.count(a.ID, func(s *dataplane.L4MinuteStats) { s.RelayBytes += uint64(m) })
				}
				if w != nil {
					return
				}
			}
			if e != nil {
				return
			}
		}
	}
	go pipe(up, c)
	go pipe(c, up)
	<-done
}
