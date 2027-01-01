// Package healthcheck runs the active origin health checks
// (OriginPool.active_health_check, feature active-health-v1).
//
// The agent probes every origin of the sites whose pool has an active
// check (S3 origins and origins refused by the address policy are not
// probed) and pushes the origins it finds unhealthy to the data plane,
// which takes them out of rotation like the passive check's marks: an
// origin that either check marks down takes no traffic.
//
//   - Schedule: a new check probes first after a random delay within its
//     interval (checks of a fresh configuration do not all start at
//     once), then every interval; at most Concurrency probes run at a
//     time. Every applied plan reconciles the checks: unchanged checks
//     keep their state and schedule, changed ones start over.
//   - Address policy: host names are resolved with the system resolver
//     (A records; AAAA only without them and when IPv6 is used, like the
//     data plane), special-purpose addresses outside the plan's origin
//     allow list are dropped, and the probe connects to an address it
//     checked: no second resolution can point it elsewhere. Without an
//     address: dns_failed {host} or address_forbidden {address}.
//   - Probe: the check's method and path (with query), Host the check's
//     host, else the origin's host_header, else its address; HTTPS with
//     SNI the origin's sni, else its host_header (without port), else its
//     address, verified against the node's trust store unless the pool
//     skips verification. HTTP/1.1, or HTTP/2 for pools that send their
//     requests over it (ALPN h2 over TLS, prior knowledge otherwise; an
//     origin that does not negotiate h2 fails the probe). Redirects are
//     not followed, at most 64 KiB of the body is read, the whole probe
//     gets the check's timeout. A status within the expected range is a
//     success; failures are connect_failed, timeout, tls_failed and
//     upstream_status {status}, the codes of the passive check.
//   - gRPC (active-health-grpc-v1): grpc.health.v1.Health/Check over
//     HTTP/2 whatever the pool's protocol (ALPN h2 over TLS, prior
//     knowledge otherwise), :authority the Host above, the check's service
//     in the request. Healthy: HTTP 200, grpc-status 0 and the status
//     SERVING; failures are upstream_status {status} (HTTP), grpc_status
//     {status} (a grpc-status other than 0) and grpc_not_serving {status}
//     (NOT_SERVING, SERVICE_UNKNOWN or UNKNOWN).
//   - PROXY protocol: to origins the pool sends it to, a probe starts its
//     connection with "PROXY UNKNOWN" (v1) or the LOCAL command (v2), as
//     the protocol has it for health checks of the proxy itself.
//   - State: an origin starts healthy, becomes unhealthy after
//     unhealthy_threshold consecutive failures and healthy again after
//     healthy_threshold consecutive successes.
package healthcheck

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/version"
)

// Error codes of failed probes (OriginHealth.last_error_code), as the
// passive check reports them.
const (
	CodeConnectFailed    = "connect_failed"
	CodeTimeout          = "timeout"
	CodeTLSFailed        = "tls_failed"
	CodeUpstreamStatus   = "upstream_status"   // status
	CodeDNSFailed        = "dns_failed"        // host
	CodeAddressForbidden = "address_forbidden" // address
	CodeGRPCStatus       = "grpc_status"       // status
	CodeGRPCNotServing   = "grpc_not_serving"  // status
)

const (
	// DefaultConcurrency bounds the probes running at a time.
	DefaultConcurrency = 64
	// maxBody is how much of a response body a probe reads.
	maxBody = 64 << 10
	// minMarkTTL is the shortest lifetime of the data plane's marks.
	minMarkTTL = 90 * time.Second
)

// Key identifies an origin of a site.
type Key struct {
	SiteID   string
	OriginID string
}

// Status is the state of a checked origin.
type Status struct {
	Key
	Healthy             bool
	ConsecutiveFailures uint32
	// LastFailureAt, LastError, LastErrorCode and LastErrorParams describe
	// the last failed probe (zero before the first one).
	LastFailureAt   time.Time
	LastError       string
	LastErrorCode   string
	LastErrorParams map[string]string
}

// Resolver resolves origin host names (*net.Resolver).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens TCP connections (*net.Dialer).
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Clock is the time source of the schedule and of failure times.
type Clock interface {
	Now() time.Time
	// AfterFunc calls f in its own goroutine after d; stop cancels it.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// Options configure a Checker; zero values take the defaults.
type Options struct {
	// Resolver resolves origin host names (default net.DefaultResolver);
	// IPv6 also looks up AAAA records for names without A records.
	Resolver Resolver
	IPv6     bool
	// Dialer connects to origins (default a net.Dialer).
	Dialer Dialer
	// RootCAs verify HTTPS origins (nil: the system roots).
	RootCAs *x509.CertPool
	// Clock schedules the probes (default real time).
	Clock Clock
	// Concurrency bounds the probes running at a time (default 64).
	Concurrency int
	// FirstDelay is the delay before the first probe of a new check
	// (default uniformly random within the interval).
	FirstDelay func(interval time.Duration) time.Duration
	// OnChange is called, from a probe's goroutine, whenever the set of
	// unhealthy origins changes.
	OnChange func()
}

// Checker runs the active health checks of the applied plan.
type Checker struct {
	opts   Options
	sem    chan struct{}
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	checks map[Key]*check
	policy configir.AddressPolicy
	// originCA is the plan's Origin CA (nil: none): the probes of pools
	// that trust it read it when they run, so a revocation applies at once.
	originCA *configir.OriginCA
	closed   bool
}

// spec is everything a probe of an origin depends on: a check with a
// different spec starts over.
type spec struct {
	check    configir.ActiveHealthCheck
	scheme   string
	address  string
	port     uint32
	host     string // Host header
	sni      string
	insecure bool // the pool skips certificate verification
	http2    bool // the pool sends its requests over HTTP/2
	// originCA: the pool verifies against the Origin CA alone and refuses
	// the certificates its CRL lists (origin-ca-v1).
	originCA bool
	// certPath and keyPath are the client certificate the pool presents
	// (origin-mtls-v1; empty: none), and ref names it.
	certRef  string
	certPath string
	keyPath  string
	// proxyProtocol is the PROXY protocol version the pool sends the
	// origin (0 none).
	proxyProtocol uint32
}

type check struct {
	key   Key
	spec  spec
	state state
	stop  func() bool
	gone  bool // removed from the checker; callbacks do nothing
}

// New returns a checker without checks; Update installs them.
func New(opts Options) *Checker {
	if opts.Resolver == nil {
		opts.Resolver = net.DefaultResolver
	}
	if opts.Dialer == nil {
		opts.Dialer = &net.Dialer{}
	}
	if opts.Clock == nil {
		opts.Clock = realClock{}
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = DefaultConcurrency
	}
	if opts.FirstDelay == nil {
		opts.FirstDelay = func(interval time.Duration) time.Duration { return rand.N(max(interval, 1)) }
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Checker{opts: opts, sem: make(chan struct{}, opts.Concurrency), ctx: ctx, cancel: cancel, checks: map[Key]*check{}}
}

// specs returns the checks a plan asks for.
func specs(plan *configir.Plan) map[Key]spec {
	out := map[Key]spec{}
	if plan == nil {
		return out
	}
	for _, s := range plan.Sites {
		if s.ActiveHealthCheck == nil {
			continue
		}
		for _, o := range s.Origins {
			if o.OBS != nil || o.S3 != nil || o.Forbidden {
				continue
			}
			sp := spec{check: *s.ActiveHealthCheck, scheme: o.Scheme, address: o.Address, port: o.Port, insecure: !s.TLSVerify, http2: s.OriginHTTP2,
				originCA: s.TLSVerify && s.OriginTrust == configir.TrustOriginCA, proxyProtocol: o.ProxyProtocol}
			// Like the data plane: HTTPS origins only, never S3 ones (skipped above).
			if c := s.OriginClientCert; c != nil && o.Scheme == configir.SchemeHTTPS {
				sp.certRef, sp.certPath, sp.keyPath = c.Ref, c.CertPath, c.KeyPath
			}
			sp.host = cmp.Or(sp.check.Host, o.HostHeader, hostOf(o.Address, o.Port, o.Scheme))
			sp.sni = cmp.Or(o.SNI, hostname(o.HostHeader), o.Address)
			out[Key{SiteID: s.ID, OriginID: o.ID}] = sp
		}
	}
	return out
}

// hostOf is the Host header for an origin address: IPv6 literals in
// brackets, a port other than the scheme's default appended.
func hostOf(address string, port uint32, scheme string) string {
	host := address
	if ip, err := netip.ParseAddr(address); err == nil && ip.Is6() {
		host = "[" + address + "]"
	}
	if (scheme == configir.SchemeHTTPS && port != 443) || (scheme != configir.SchemeHTTPS && port != 80) {
		host += ":" + strconv.Itoa(int(port))
	}
	return host
}

// hostname strips the port (and the brackets of an IPv6 literal) from a
// Host header value.
func hostname(h string) string {
	if h == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(h); err == nil {
		return ap.Addr().String()
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.String()
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return strings.ToLower(h)
}

// Update reconciles the checks with plan (nil: none): checks that are
// gone or changed stop, new and changed ones start, unchanged ones keep
// their state and schedule.
func (c *Checker) Update(plan *configir.Plan) {
	want := specs(plan)
	var allowed []string
	if plan != nil {
		allowed = plan.OriginAllowedCIDRs
	}
	policy, _, _ := configir.NewAddressPolicy(allowed)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.policy = policy
	if plan != nil {
		c.originCA = plan.OriginCA
	} else {
		c.originCA = nil
	}
	changed := false
	for k, ch := range c.checks {
		if sp, ok := want[k]; ok && sp == ch.spec {
			continue
		}
		ch.gone = true
		ch.stop()
		delete(c.checks, k)
		changed = changed || !ch.state.healthy
	}
	for _, k := range slices.SortedFunc(maps.Keys(want), compareKeys) {
		if _, ok := c.checks[k]; ok {
			continue
		}
		ch := &check{key: k, spec: want[k], state: state{healthy: true}}
		c.checks[k] = ch
		c.scheduleLocked(ch, c.opts.FirstDelay(ch.spec.check.Interval))
	}
	c.mu.Unlock()
	if changed {
		c.changed()
	}
}

func compareKeys(a, b Key) int {
	return cmp.Or(strings.Compare(a.SiteID, b.SiteID), strings.Compare(a.OriginID, b.OriginID))
}

func (c *Checker) changed() {
	if c.opts.OnChange != nil {
		c.opts.OnChange()
	}
}

// scheduleLocked arms the next probe of ch after d; c.mu must be held.
func (c *Checker) scheduleLocked(ch *check, d time.Duration) {
	ch.stop = c.opts.Clock.AfterFunc(d, func() { c.run(ch) })
}

// run probes ch once (waiting for a free slot) and schedules the next
// probe one interval after this one started.
func (c *Checker) run(ch *check) {
	select {
	case c.sem <- struct{}{}:
	case <-c.ctx.Done():
		return
	}
	defer func() { <-c.sem }()
	c.mu.Lock()
	if ch.gone {
		c.mu.Unlock()
		return
	}
	sp, policy := ch.spec, c.policy
	c.mu.Unlock()

	start := c.opts.Clock.Now()
	r := c.probe(c.ctx, sp, policy)

	c.mu.Lock()
	if ch.gone || c.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	changed := ch.state.record(r, c.opts.Clock.Now(), sp.check.HealthyThreshold, sp.check.UnhealthyThreshold)
	c.scheduleLocked(ch, max(sp.check.Interval-c.opts.Clock.Now().Sub(start), 0))
	c.mu.Unlock()
	if changed {
		c.changed()
	}
}

// Close stops every check; probes in flight are abandoned.
func (c *Checker) Close() {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for k, ch := range c.checks {
		ch.gone = true
		ch.stop()
		delete(c.checks, k)
	}
}

// Active reports whether any origin is checked.
func (c *Checker) Active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.checks) > 0
}

// Down returns the unhealthy origins, sorted.
func (c *Checker) Down() []Key {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Key
	for k, ch := range c.checks {
		if !ch.state.healthy {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, compareKeys)
	return out
}

// Statuses returns the checked origins that are unhealthy or have
// consecutive failures, sorted.
func (c *Checker) Statuses() []Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Status
	for k, ch := range c.checks {
		st := ch.state
		if st.healthy && st.failures == 0 {
			continue
		}
		out = append(out, Status{
			Key: k, Healthy: st.healthy, ConsecutiveFailures: st.failures, LastFailureAt: st.lastFailureAt,
			LastError: st.lastError, LastErrorCode: st.lastCode, LastErrorParams: maps.Clone(st.lastParams),
		})
	}
	slices.SortFunc(out, func(a, b Status) int { return compareKeys(a.Key, b.Key) })
	return out
}

// TTL is how long the data plane keeps the marks of a push: three of the
// longest intervals, at least 90 seconds, so that the marks of an agent
// that stopped pushing expire while a live agent refreshes them in time.
func (c *Checker) TTL() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := minMarkTTL
	for _, ch := range c.checks {
		ttl = max(ttl, 3*ch.spec.check.Interval)
	}
	return ttl
}

// state is the health of a checked origin.
type state struct {
	healthy             bool
	failures, successes uint32 // consecutive
	lastFailureAt       time.Time
	lastError, lastCode string
	lastParams          map[string]string
}

// record applies a probe result and reports whether the origin turned
// healthy or unhealthy.
func (s *state) record(r result, now time.Time, healthyThreshold, unhealthyThreshold uint32) bool {
	if r.ok {
		s.failures = 0
		s.successes = min(s.successes+1, healthyThreshold)
		if !s.healthy && s.successes >= healthyThreshold {
			s.healthy = true
			return true
		}
		return false
	}
	s.successes = 0
	if s.failures < ^uint32(0) {
		s.failures++
	}
	s.lastFailureAt, s.lastError, s.lastCode, s.lastParams = now, r.err, r.code, r.params
	if s.healthy && s.failures >= unhealthyThreshold {
		s.healthy = false
		return true
	}
	return false
}

// result is the outcome of one probe.
type result struct {
	ok     bool
	code   string
	params map[string]string
	err    string
}

func failure(code string, params map[string]string, format string, args ...any) result {
	return result{code: code, params: params, err: fmt.Sprintf(format, args...)}
}

// timedOut reports whether err ends a probe because its time ran out.
func timedOut(ctx context.Context, err error) bool {
	var netErr net.Error
	return ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}

// probe checks an origin once.
func (c *Checker) probe(parent context.Context, sp spec, policy configir.AddressPolicy) result {
	ctx, cancel := context.WithTimeout(parent, sp.check.Timeout)
	defer cancel()
	timeout := failure(CodeTimeout, nil, "timeout after %s", sp.check.Timeout)

	addrs, fail := c.addresses(ctx, sp.address, policy)
	if fail != nil {
		return *fail
	}
	var conn net.Conn
	var dialErr error
	for _, ip := range addrs {
		conn, dialErr = c.opts.Dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(sp.port)).String())
		if dialErr == nil || ctx.Err() != nil {
			break
		}
	}
	if conn == nil {
		if timedOut(ctx, dialErr) {
			return timeout
		}
		return failure(CodeConnectFailed, nil, "connect: %v", dialErr)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if header := proxyHeader(sp.proxyProtocol); header != "" {
		if _, err := io.WriteString(conn, header); err != nil {
			if timedOut(ctx, err) {
				return timeout
			}
			return failure(CodeConnectFailed, nil, "send PROXY protocol header: %v", err)
		}
	}
	// gRPC goes over HTTP/2 whatever the pool's protocol.
	h2 := sp.http2 || sp.check.GRPC
	alpn := "http/1.1"
	if h2 {
		alpn = "h2"
	}
	if sp.scheme == configir.SchemeHTTPS {
		config, fail := c.tlsConfig(sp, alpn)
		if fail != nil {
			return *fail
		}
		tc := tls.Client(conn, config)
		if err := tc.HandshakeContext(ctx); err != nil {
			if timedOut(ctx, err) {
				return timeout
			}
			return failure(CodeTLSFailed, nil, "TLS handshake: %v", err)
		}
		// The data plane offers h2 alone and has no fallback either.
		if got := tc.ConnectionState().NegotiatedProtocol; h2 && got != "h2" {
			return failure(CodeConnectFailed, nil, "origin does not speak HTTP/2 (ALPN %q)", got)
		}
		conn = tc
	}
	if sp.check.GRPC {
		return probeGRPC(ctx, conn, sp, timeout)
	}
	var resp *http.Response
	var err error
	if sp.http2 {
		resp, err = roundTripHTTP2(ctx, conn, sp, sp.check.Method, sp.check.Path, http.Header{}, nil)
	} else {
		resp, err = roundTripHTTP1(conn, sp)
	}
	if err != nil {
		if timedOut(ctx, err) {
			return timeout
		}
		return failure(CodeConnectFailed, nil, "%v", err)
	}
	// Closing the body would read it to the end; the deferred close of
	// the connection ends it instead.
	_, _ = io.CopyN(io.Discard, resp.Body, maxBody)
	if code := uint32(resp.StatusCode); code < sp.check.ExpectedStatusMin || code > sp.check.ExpectedStatusMax {
		return failure(CodeUpstreamStatus, map[string]string{"status": strconv.Itoa(resp.StatusCode)}, "HTTP %d", resp.StatusCode)
	}
	return result{ok: true}
}

// tlsConfig is the TLS client configuration of a probe, as the data plane
// connects to the origin: the node's trust store, or the Origin CA alone
// and its CRL, and the pool's client certificate.
func (c *Checker) tlsConfig(sp spec, alpn string) (*tls.Config, *result) {
	config := &tls.Config{
		ServerName:         sp.sni,
		RootCAs:            c.opts.RootCAs,
		InsecureSkipVerify: sp.insecure, //nolint:gosec // the pool's skip_tls_verify
		NextProtos:         []string{alpn},
	}
	if sp.originCA {
		c.mu.Lock()
		ca := c.originCA
		c.mu.Unlock()
		if ca == nil || len(ca.Authorities) == 0 {
			r := failure(CodeTLSFailed, nil, "the Origin CA is missing")
			return nil, &r
		}
		// During a rotation the previous Origin CA too.
		roots := x509.NewCertPool()
		for _, cert := range ca.Certificates() {
			roots.AddCert(cert)
		}
		config.RootCAs = roots
		config.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 && ca.IsRevoked(cs.PeerCertificates[0]) {
				return errors.New("the origin's certificate is revoked")
			}
			return nil
		}
	}
	if sp.certPath != "" {
		pair, err := tls.LoadX509KeyPair(sp.certPath, sp.keyPath)
		if err != nil {
			r := failure(CodeTLSFailed, nil, "client certificate: %v", err)
			return nil, &r
		}
		config.Certificates = []tls.Certificate{pair}
	}
	return config, nil
}

// userAgent is the User-Agent of the probes.
var userAgent = "edgeweir-node-healthcheck/" + version.Version

// roundTripHTTP1 sends the probe's request over conn with HTTP/1.1 and
// reads the response header.
func roundTripHTTP1(conn net.Conn, sp spec) (*http.Response, error) {
	// Method, path and Host were validated (configir): printable ASCII
	// without spaces.
	req := sp.check.Method + " " + sp.check.Path + " HTTP/1.1\r\nHost: " + sp.host +
		"\r\nUser-Agent: " + userAgent + "\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: sp.check.Method})
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return resp, nil
}

// roundTripHTTP2 sends a request of the probe over conn (TLS with h2
// negotiated, or plain for prior knowledge) with HTTP/2 and reads the
// response header. The path goes out as it is (:path), the Host as
// :authority; header adds to the probe's User-Agent and Accept.
func roundTripHTTP2(ctx context.Context, conn net.Conn, sp spec, method, path string, header http.Header, body []byte) (*http.Response, error) {
	var protocols http.Protocols
	dial := func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	t := &http.Transport{Protocols: &protocols, DisableCompression: true}
	scheme := "http"
	if sp.scheme == configir.SchemeHTTPS {
		scheme = "https"
		protocols.SetHTTP2(true)
		t.DialTLSContext = dial
	} else {
		protocols.SetUnencryptedHTTP2(true)
		t.DialContext = dial
	}
	defer t.CloseIdleConnections()
	header.Set("User-Agent", userAgent)
	if header.Get("Accept") == "" {
		header.Set("Accept", "*/*")
	}
	req := (&http.Request{
		Method: method,
		URL:    &url.URL{Scheme: scheme, Host: sp.host, Opaque: path},
		Header: header,
		Host:   sp.host,
	}).WithContext(ctx)
	if body != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	resp, err := t.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP/2 request: %w", err)
	}
	return resp, nil
}

// addresses returns the addresses a probe of host may connect to, or the
// failure: dns_failed when the name does not resolve, address_forbidden
// when every address is a special-purpose one outside the allow list.
func (c *Checker) addresses(ctx context.Context, host string, policy configir.AddressPolicy) ([]netip.Addr, *result) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if policy.Forbidden(ip) {
			r := failure(CodeAddressForbidden, map[string]string{"address": ip.String()},
				"address %s is a special-purpose address outside the origin allow list", ip)
			return nil, &r
		}
		return []netip.Addr{ip}, nil
	}
	addrs, err := c.opts.Resolver.LookupNetIP(ctx, "ip4", host)
	if (err != nil || len(addrs) == 0) && c.opts.IPv6 {
		addrs, err = c.opts.Resolver.LookupNetIP(ctx, "ip6", host)
	}
	if err == nil && len(addrs) == 0 {
		err = errors.New("no address")
	}
	if err != nil {
		r := failure(CodeDNSFailed, map[string]string{"host": host}, "dns %s: %v", host, err)
		return nil, &r
	}
	var allowed []netip.Addr
	for _, ip := range addrs {
		if ip = ip.Unmap(); !policy.Forbidden(ip) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		first := addrs[0].Unmap()
		r := failure(CodeAddressForbidden, map[string]string{"address": first.String()},
			"dns %s: every address (e.g. %s) is a special-purpose address outside the origin allow list", host, first)
		return nil, &r
	}
	return allowed, nil
}

// proxyHeader is what a probe writes before anything else to an origin
// that is sent PROXY protocol of version v: "PROXY UNKNOWN" (v1) or the
// LOCAL command without addresses (v2), the forms the protocol defines for
// connections the proxy opens on its own, such as health checks.
func proxyHeader(v uint32) string {
	switch v {
	case 1:
		return "PROXY UNKNOWN\r\n"
	case 2:
		return "\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00"
	}
	return ""
}

// The grpc.health.v1 method a gRPC probe calls and the statuses of its
// answer (HealthCheckResponse.ServingStatus).
const grpcHealthPath = "/grpc.health.v1.Health/Check"

var servingStatus = map[uint64]string{0: "UNKNOWN", 1: "SERVING", 2: "NOT_SERVING", 3: "SERVICE_UNKNOWN"}

// grpcHealthRequest is the length-prefixed message of a
// HealthCheckRequest asking about service.
func grpcHealthRequest(service string) []byte {
	var msg []byte
	if service != "" {
		msg = protowire.AppendTag(msg, 1, protowire.BytesType)
		msg = protowire.AppendString(msg, service)
	}
	out := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(out[1:], uint32(len(msg)))
	return append(out, msg...)
}

// grpcServingStatus reads HealthCheckResponse.status from the body of a
// gRPC answer: one uncompressed length-prefixed message (an empty one is
// UNKNOWN, the default).
func grpcServingStatus(body []byte) (uint64, error) {
	if len(body) < 5 {
		return 0, errors.New("no response message")
	}
	if body[0] != 0 {
		return 0, errors.New("compressed response message")
	}
	n := binary.BigEndian.Uint32(body[1:5])
	if uint64(n) != uint64(len(body)-5) {
		return 0, fmt.Errorf("response message of %d bytes in a body of %d", n, len(body))
	}
	msg, status := body[5:], uint64(0)
	for len(msg) > 0 {
		num, typ, n := protowire.ConsumeTag(msg)
		if n < 0 {
			return 0, protowire.ParseError(n)
		}
		msg = msg[n:]
		if num == 1 && typ == protowire.VarintType {
			v, n := protowire.ConsumeVarint(msg)
			if n < 0 {
				return 0, protowire.ParseError(n)
			}
			status, msg = v, msg[n:]
			continue
		}
		if n = protowire.ConsumeFieldValue(num, typ, msg); n < 0 {
			return 0, protowire.ParseError(n)
		}
		msg = msg[n:]
	}
	return status, nil
}

// probeGRPC calls grpc.health.v1.Health/Check over conn (HTTP/2 ready to
// use: TLS with h2 negotiated, or plain for prior knowledge).
func probeGRPC(ctx context.Context, conn net.Conn, sp spec, timeout result) result {
	header := http.Header{"Content-Type": {"application/grpc"}, "Te": {"trailers"}, "Accept": {"application/grpc"}}
	resp, err := roundTripHTTP2(ctx, conn, sp, http.MethodPost, grpcHealthPath, header, grpcHealthRequest(sp.check.GRPCService))
	if err != nil {
		if timedOut(ctx, err) {
			return timeout
		}
		return failure(CodeConnectFailed, nil, "%v", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		if timedOut(ctx, err) {
			return timeout
		}
		return failure(CodeConnectFailed, nil, "read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return failure(CodeUpstreamStatus, map[string]string{"status": strconv.Itoa(resp.StatusCode)}, "HTTP %d", resp.StatusCode)
	}
	// A trailers-only answer carries the status in its header.
	status := cmp.Or(resp.Header.Get("Grpc-Status"), resp.Trailer.Get("Grpc-Status"))
	if status == "" {
		return failure(CodeGRPCStatus, map[string]string{"status": "2"}, "gRPC answer without grpc-status")
	}
	if status != "0" {
		message := cmp.Or(resp.Header.Get("Grpc-Message"), resp.Trailer.Get("Grpc-Message"))
		return failure(CodeGRPCStatus, map[string]string{"status": status}, "gRPC status %s %s", status, message)
	}
	if len(body) > maxBody {
		return failure(CodeGRPCStatus, map[string]string{"status": "8"}, "gRPC response larger than %d bytes", maxBody)
	}
	serving, err := grpcServingStatus(body)
	if err != nil {
		return failure(CodeGRPCStatus, map[string]string{"status": "13"}, "gRPC health response: %v", err)
	}
	if serving != 1 {
		name := cmp.Or(servingStatus[serving], strconv.FormatUint(serving, 10))
		return failure(CodeGRPCNotServing, map[string]string{"status": name}, "gRPC health %s", name)
	}
	return result{ok: true}
}
