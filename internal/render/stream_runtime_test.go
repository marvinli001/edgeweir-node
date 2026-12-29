//go:build streamtest

package render

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

// Run with NGINX_BIN pointing at an unpacked OpenResty tree and optional
// MODSECURITY_MODULE. Only the test origin and the rendered proxy use TCP.
func TestLiveStream(t *testing.T) {
	for _, hop := range []string{"edge", "origin", "both"} {
		t.Run(hop, func(t *testing.T) { liveStream(t, hop) })
	}
}

func TestStreamProtocols(t *testing.T) {
	liveStream(t, "protocols")
}

func liveStream(t *testing.T, hop string) {
	root := t.TempDir()
	const firstEvent = "id: 17\ndata: first\n\n"
	const nextEvent = "id: 18\ndata: next\n\n"
	var posts, backup, objects atomic.Int32
	first := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 2)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Edgeweir-Stream") != "" {
			t.Error("internal stream header reached the origin")
		}
		w.Header().Set("X-Accel-Buffering", "yes")
		w.Header().Set("Cache-Control", "public,max-age=300")
		switch strings.TrimPrefix(r.URL.Path, "/stream") {
		case "/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			_ = c.Write(r.Context(), websocket.MessageText, []byte(r.Proto))
			_ = c.Close(websocket.StatusNormalClosure, "")
		case "/grpc":
			msg, err := io.ReadAll(r.Body)
			if err != nil || r.ProtoMajor != 2 || r.Header.Get("Content-Type") != "application/grpc" {
				t.Error("expected native gRPC over HTTP/2")
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
			w.Write(msg)
			w.Header().Set("Grpc-Status", "0")
		case "/file":
			objects.Add(1)
			w.Header().Set("Content-Length", "6")
			fmt.Fprint(w, "static")
		case "/upload":
			if _, err := io.ReadFull(r.Body, make([]byte, 5)); err == nil {
				first <- struct{}{}
			}
			io.Copy(io.Discard, r.Body)
		case "/post":
			posts.Add(1)
			w.WriteHeader(503)
		case "/cancel", "/idle":
			if r.URL.Path == "/stream/cancel" {
				w.Header().Set("Content-Type", "text/event-stream")
				if r.Header.Get("Last-Event-ID") == "17" {
					fmt.Fprint(w, nextEvent)
					return
				}
				fmt.Fprint(w, firstEvent)
				w.(http.Flusher).Flush()
			}
			select {
			case <-r.Context().Done():
				cancelled <- struct{}{}
			case <-time.After(22 * time.Second):
				t.Error("orphaned origin")
			}
		case "/long":
			for i := 0; i < 62; i++ {
				fmt.Fprint(w, ": heartbeat\n\n")
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(5 * time.Second):
				}
			}
		case "/id":
			fmt.Fprint(w, r.Header.Get("X-Test-User"))
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < 10; i++ {
				fmt.Fprintf(w, ": beat\n\ndata: %d %d ", i, time.Now().UnixMilli())
				w.Write([]byte{0xe6})
				w.(http.Flusher).Flush()
				w.Write([]byte{0xb5, 0x81, 10, 10})
				w.(http.Flusher).Flush()
				time.Sleep(time.Second)
			}
		}
	}))
	if hop == "protocols" {
		origin.Config.Protocols = new(http.Protocols)
		origin.Config.Protocols.SetHTTP1(true)
		origin.Config.Protocols.SetUnencryptedHTTP2(true)
	}
	origin.Start()
	defer origin.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backup.Add(1)
	}))
	defer second.Close()
	host := "chat.test"
	s := contentSite("live", host)
	s.RangeSlice = true
	s.CacheRules = []*nodev1.CacheRule{{
		Id: "files", Action: nodev1.CacheAction_CACHE_ACTION_CACHE, EdgeTtlSeconds: 120,
		Match:              &nodev1.CacheRuleMatch{Paths: []string{"/file"}},
		OriginCacheControl: nodev1.OriginCacheControl_ORIGIN_CACHE_CONTROL_OVERRIDE,
	}}
	s.RequestBodyLimit = proto.Uint64(32768)
	s.OriginPool.Origins = nil
	for i, server := range []*httptest.Server{origin, second} {
		s.OriginPool.Origins = append(s.OriginPool.Origins, &nodev1.Origin{
			Id: fmt.Sprintf("o%d", i), Address: "127.0.0.1", Weight: 1, Backup: i == 1,
			Port: uint32(server.Listener.Addr().(*net.TCPAddr).Port), Scheme: nodev1.OriginScheme_ORIGIN_SCHEME_HTTP,
		})
	}
	s.OriginPool.StreamPolicies = []*nodev1.StreamPolicy{
		{Host: host, PathPrefix: "/stream", Methods: []string{"GET", "POST"}, RequestBuffering: true, BypassCache: true, IdleTimeoutSeconds: 15},
		{Host: host, Path: "/upload", Methods: []string{"PUT"}, BypassCache: true, IdleTimeoutSeconds: 120},
	}
	if path := os.Getenv("STREAM_CONFIG"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		wire := new(nodev1.NodeConfig)
		if err := proto.Unmarshal(raw, wire); err != nil {
			t.Fatal(err)
		}
		if err := configir.VerifyHash(wire); err != nil {
			t.Fatal(err)
		}
		if _, err := configir.Build(wire, configir.Options{}); err != nil {
			t.Fatal(err)
		}
		if len(wire.Sites) != 1 || len(wire.Sites[0].GetOriginPool().GetStreamPolicies()) != 2 {
			t.Fatal("expected one site with the two test policies")
		}
		s.OriginPool.StreamPolicies = wire.Sites[0].OriginPool.StreamPolicies
		t.Logf("verified control plane revision %d", wire.Revision)
	}
	cfg := &nodev1.NodeConfig{Sites: []*nodev1.Site{s}, Revision: 1, OriginAllowedCidrs: []string{"127.0.0.1/32"},
		RequiredFeatures: []string{configir.FeatureStreamPolicies, configir.FeatureSiteContent}}
	if hop == "protocols" {
		s.OriginPool.Protocol = nodev1.OriginProtocol_ORIGIN_PROTOCOL_HTTP2
		s.OriginPool.Grpc = true
		cfg.RequiredFeatures = append(cfg.RequiredFeatures, configir.FeatureOriginHTTP2)
	}
	p := params()
	p.Prefix, p.CacheDir = root, root+"/cache"
	p.WorkerProcesses, p.ErrorLogLevel = "1", "info"
	p.ControlSocket, p.OriginSocket, p.EdgeSocket, p.AgentSocket = root+"/ctl", root+"/o", root+"/e", root+"/a"
	p.LuaDir, _ = filepath.Abs("../../lua")
	p.ModSecurityModule = os.Getenv("MODSECURITY_MODULE")
	if hop != "protocols" && p.ModSecurityModule != "" {
		ai := proto.Clone(s).(*nodev1.Site)
		ai.OriginPool.Origins[0].Id, ai.OriginPool.Origins[1].Id = "ai0", "ai1"
		ai.Id, ai.Domains[0].Name, ai.OriginPool.Id = "ai", "ai.test", "ai-pool"
		ai.CacheRules = nil
		ai.OriginPool.StreamPolicies = ai.OriginPool.StreamPolicies[:1]
		ai.OriginPool.StreamPolicies[0].Host = "ai.test"
		ai.Waf = &nodev1.SiteWaf{Mode: "block", ParanoiaLevel: 1, AnomalyThreshold: 5, RequestBodyLimit: 131072}
		cfg.Sites = append(cfg.Sites, ai)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint32(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	plan, err := configir.Build(cfg, configir.Options{DefaultPort: port, ExtraFeatures: []string{configir.FeatureModSecurity}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"conf", "cache", "tmp", "logs"} {
		if err := os.Mkdir(root+"/"+name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if hop == "protocols" {
		configureStreamTLS(t, root, plan)
	}
	if plan.UsesWAF() {
		path, _, err := ModSecurityConf(p, plan)
		if err != nil {
			t.Fatal(err)
		}
		rule := "SecRuleEngine On\nSecRequestBodyAccess On\nSecAuditEngine Off\nSecRule REQUEST_BODY \"@contains blocked-input\" \"id:390001,phase:2,deny,status:403,nolog\"\n"
		if err := os.WriteFile(path, []byte(rule), 0600); err != nil {
			t.Fatal(err)
		}
	}
	conf, err := Render(p, plan)
	if err != nil {
		t.Fatal(err)
	}
	config := "env LUA_PATH;\nenv LUA_CPATH;\n" + string(conf)
	if hop == "edge" || hop == "origin" {
		// Keep exactly one hop unbuffered for the two timing controls.
		location := "@edgeweir_stream_response"
		if hop == "edge" {
			location = "@edgeweir_origin_response"
		}
		parts := strings.Split(config, "location "+location+" {")
		if len(parts) == 1 {
			t.Fatal("missing control location", location)
		}
		for i := 1; i < len(parts); i++ {
			parts[i] = strings.Replace(parts[i], "proxy_buffering off;", "proxy_buffering on;", 1)
		}
		config = strings.Join(parts, "location "+location+" {")
	}
	// The ordinary proxy can flush small writes too. Identify the actual
	// location independently of timing, without changing its buffering.
	config = strings.ReplaceAll(config, "proxy_ignore_client_abort off;", "proxy_ignore_client_abort off; add_header X-Fixture-Stream yes always;")
	config = strings.ReplaceAll(config, fmt.Sprintf("listen %d", port), fmt.Sprintf("listen 127.0.0.1:%d", port))
	if err := os.WriteFile(root+"/nginx.conf", []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Getenv("NGINX_BIN"), "-p", root+"/", "-c", root+"/nginx.conf", "-g", "daemon off;")
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		if strings.Contains(logs.String(), "blocked-input") {
			t.Error("WAF request body leaked to the error log")
		}
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, "stream mode=") || t.Failed() && !strings.Contains(line, "blocked-input") {
				t.Log(line)
			}
		}
	}()
	control := dataplane.NewClient(p.ControlSocket)
	ctx := context.Background()
	for deadline := time.Now().Add(5 * time.Second); control.Health(ctx) != nil; {
		if time.Now().After(deadline) {
			t.Fatal("control socket not ready")
		}
		time.Sleep(30 * time.Millisecond)
	}
	table := dataplane.FromPlan(plan)
	install := func() {
		table.ContentHash = fmt.Sprintf("%064x", table.Revision)
		if _, err := control.PutSites(ctx, table); err != nil {
			t.Fatal(err)
		}
	}
	install()
	if hop == "protocols" {
		verifyStreamProtocols(t, root, port, table, install)
		return
	}
	client := &http.Client{Timeout: 25 * time.Second}
	request := func(method, domain, path, user string, body io.Reader) *http.Response {
		if path != "/file" && path != "/upload" {
			path = "/stream" + path
		}
		req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = domain
		req.Header.Set("X-Test-User", user)
		req.Header.Set("X-Edgeweir-Stream", "duplex:3600")
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	check := func(resp *http.Response, status int) string {
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatalf("status=%d want=%d err=%v", resp.StatusCode, status, err)
		}
		return string(data)
	}
	for range 2 {
		if check(request("GET", host, "/file", "", nil), 200) != "static" {
			t.Fatal("static object changed")
		}
	}
	if objects.Load() != 1 {
		t.Errorf("static origin requests=%d", objects.Load())
	}
	for _, id := range []string{"a", "b"} {
		if check(request("GET", host, "/id", id, nil), 200) != id {
			t.Fatal("identity shared")
		}
	}
	if plan.UsesWAF() {
		check(request("POST", "ai.test", "/post", "", strings.NewReader("x=blocked-input")), 403)
		if posts.Load() != 0 {
			t.Fatal("blocked POST reached origin")
		}
		host = "ai.test"
	}
	testEvents := func(enabled bool) {
		method := "GET"
		var body io.Reader
		if enabled && plan.UsesWAF() {
			method, body = "POST", strings.NewReader("x=allowed")
		}
		resp := request(method, host, "/events", "", body)
		defer resp.Body.Close()
		reader := bufio.NewReader(resp.Body)
		var sent, got [10]int64
		for i := range sent {
			beat, _ := reader.ReadString('\n')
			blank, _ := reader.ReadString('\n')
			line, _ := reader.ReadString('\n')
			end, _ := reader.ReadString('\n')
			got[i] = time.Now().UnixMilli()
			var index int
			n, _ := fmt.Sscanf(line, "data: %d %d", &index, &sent[i])
			if n != 2 || index != i || !strings.HasSuffix(line, " 流\n") || beat != ": beat\n" || blank != "\n" || end != "\n" {
				t.Fatalf("invalid event %d, status %d", i, resp.StatusCode)
			}
		}
		if _, err := reader.ReadByte(); err != io.EOF {
			t.Fatal("missing EOF")
		}
		t.Logf("stream=%v sent=%v received=%v", enabled, sent, got)
		if (resp.Header.Get("X-Fixture-Stream") != "") != enabled {
			t.Errorf("unexpected streaming location, enabled=%v", enabled)
		}
		if enabled && hop == "both" && (got[0] >= sent[1] || got[8] >= sent[9]) {
			t.Error("events buffered")
		}
	}
	testEvents(true)
	if hop != "both" {
		return
	}
	host = "chat.test"
	check(request("POST", host, "/post", "", strings.NewReader("x=ok")), 503)
	if posts.Load() != 1 || backup.Load() != 0 {
		t.Fatalf("posts=%d backup=%d", posts.Load(), backup.Load())
	}
	reader, writer := io.Pipe()
	go func() {
		defer writer.Close()
		writer.Write([]byte("first"))
		select {
		case <-first:
			t.Log("origin received upload prefix before EOF")
		case <-time.After(3 * time.Second):
			t.Error("upload buffered")
		}
		writer.Write([]byte("last"))
	}()
	check(request("PUT", host, "/upload", "", reader), 200)
	check(request("PUT", host, "/upload", "", strings.NewReader(strings.Repeat("x", 32769))), 413)
	for _, path := range []string{"/cancel", "/idle"} {
		resp := request("GET", host, path, "", nil)
		if path == "/cancel" {
			event := make([]byte, len(firstEvent))
			_, err := io.ReadFull(resp.Body, event)
			resp.Body.Close()
			if err != nil || string(event) != firstEvent {
				t.Fatalf("initial event: %q %v", event, err)
			}
		} else {
			check(resp, 504)
		}
		select {
		case <-cancelled:
			t.Log(path, "origin released")
			if path == "/cancel" {
				resume := resp.Request.Clone(ctx)
				resume.Header.Set("Last-Event-ID", "17")
				reconnected, err := client.Do(resume)
				if err != nil {
					t.Fatal(err)
				}
				if check(reconnected, 200) != nextEvent {
					t.Fatal("SSE did not resume at the origin's next event")
				}
				t.Log("resumed with Last-Event-ID 17, received only event 18")
			}
		case <-time.After(2 * time.Second):
			t.Fatal(path, "origin not released")
		}
	}
	if os.Getenv("STREAM_LONG") == "1" {
		client.Timeout = 330 * time.Second
		// Top URL and origin dimensions can arrive on a later drain. They
		// carry no billable traffic, so compare the edge counters themselves.
		drain := func() (requests, sent, received uint64) {
			t.Helper()
			rows, err := control.DrainStats(ctx, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.SiteID == s.Id {
					requests += row.Requests
					sent += row.BytesSent
					received += row.BytesReceived
				}
			}
			t.Logf("drain requests=%d sent=%d received=%d", requests, sent, received)
			return
		}
		expectEmpty := func() {
			t.Helper()
			if requests, sent, received := drain(); requests != 0 || sent != 0 || received != 0 {
				t.Fatal("unexpected traffic outside completion window")
			}
		}
		drain()
		start := time.Now()
		long := request("GET", host, "/long", "", nil)
		for range 5 {
			time.Sleep(time.Minute)
			expectEmpty()
		}
		payload := check(long, 200)
		requests, sent, received := drain()
		if requests != 1 || strings.Count(payload, ": heartbeat") != 62 || sent < uint64(len(payload)) || received == 0 {
			t.Fatal("incorrect completion accounting")
		}
		t.Logf("duration=%v requests=1 bytes=%d", time.Since(start), sent)
		expectEmpty()
	}
	inFlight := request("GET", host, "/events", "", nil)
	table.Revision++
	for i := range table.Sites {
		table.Sites[i].StreamPolicies = nil
	}
	install()
	testEvents(false)
	if strings.Count(check(inFlight, 200), "data: ") != 10 {
		t.Fatal("in-flight response truncated after disabling policies")
	}
}

func configureStreamTLS(t *testing.T, root string, plan *configir.Plan) {
	t.Helper()
	cert, key := root+"/conf/bootstrap.crt", root+"/conf/bootstrap.key"
	if out, err := exec.Command("openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-days", "1",
		"-subj", "/CN=chat.test", "-addext", "subjectAltName=DNS:chat.test", "-keyout", key, "-out", cert).CombinedOutput(); err != nil {
		t.Fatalf("test certificate: %s: %v", out, err)
	}
	chain, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &plan.Sites[0]
	s.CertificateID = "fixture"
	s.Certificate = &configir.Certificate{ChainPEM: string(chain), PrivateKeyPEM: string(secret), Fingerprint: strings.Repeat("a", 64)}
	s.TLSSessionContext = strings.Repeat("1", 64)
	s.TLS = &configir.TLSOptions{HTTP2: true, HTTP3: true, MinimumVersion: "1.2", CipherProfile: "modern"}
	plan.Listeners[0] = configir.Listener{Port: plan.Listeners[0].Port, TLS: true, HTTP2: true, HTTP3: true}
}

func verifyStreamProtocols(t *testing.T, root string, port uint32, table *dataplane.SiteTable, install func()) {
	t.Helper()
	domain := fmt.Sprintf("chat.test:%d", port)
	cert, key := root+"/conf/bootstrap.crt", root+"/conf/bootstrap.key"
	curl := func(t *testing.T, version, path, body string, flags ...string) string {
		t.Helper()
		args := []string{"-sS", "--max-time", "12", "--noproxy", "*", "--cacert", cert, "--resolve", domain + ":127.0.0.1",
			version, "https://" + domain + path, "-w", ":%{http_version}:%{response_code}"}
		cmd := exec.Command("curl", append(args, flags...)...)
		cmd.Stdin = strings.NewReader(body)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %s: %v", path, version, out, err)
		}
		return string(out)
	}
	for _, c := range []struct{ flag, version string }{{"--http1.1", "1.1"}, {"--http2", "2"}, {"--http3-only", "3"}} {
		t.Run(c.flag, func(t *testing.T) {
			got := curl(t, c.flag, "/stream/id", "", "-H", "X-Test-User: protocol")
			if got != "protocol:"+c.version+":200" {
				t.Errorf("stream transport: %q", got)
			}
		})
	}
	t.Run("grpc", func(t *testing.T) {
		frame := "\x00\x00\x00\x00\x01x"
		reply := curl(t, "--http2", "/stream/grpc", frame, "-i", "-H", "Content-Type: application/grpc", "-H", "TE: trailers", "--data-binary", "@-")
		if !strings.Contains(reply, frame) || !strings.Contains(strings.ToLower(reply), "grpc-status: 0") ||
			!strings.HasSuffix(reply, ":2:200") || strings.Contains(strings.ToLower(reply), "x-fixture-stream") {
			t.Errorf("gRPC response or trailers: %q", reply)
		}
	})
	t.Run("websocket", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(table.Sites[0].Certificate.ChainPEM))
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "chat.test"}}}
		c, _, err := websocket.Dial(ctx, fmt.Sprintf("wss://127.0.0.1:%d/stream/ws", port), &websocket.DialOptions{Host: domain, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseNow()
		_, msg, err := c.Read(ctx)
		if err != nil || string(msg) != "HTTP/1.1" {
			t.Fatalf("expected HTTP/1.1 upgrade: %s %v", msg, err)
		}
	})
	t.Run("mtls", func(t *testing.T) {
		s := &table.Sites[0]
		s.ClientCertificate = &configir.ClientCertificate{Mode: configir.ClientCertRequired, CAPEM: s.Certificate.ChainPEM, Depth: 1}
		s.TLSSessionContext = strings.Repeat("2", 64)
		table.Revision++
		install()
		if !strings.HasSuffix(curl(t, "--http2", "/stream/id", ""), ":2:403") ||
			curl(t, "--http2", "/stream/id", "", "--cert", cert, "--key", key, "-H", "X-Test-User: mtls") != "mtls:2:200" {
			t.Error("stream did not enforce mTLS")
		}
	})
}
