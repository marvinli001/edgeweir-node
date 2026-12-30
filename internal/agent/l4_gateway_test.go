package agent

import (
	"bufio"

	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/dataplane"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
	"github.com/marvinli001/edgeweir-node/internal/pki"
	"github.com/marvinli001/edgeweir-node/internal/pki/pkitest"
)

func hopCert(t *testing.T, ca *pkitest.CA, id string) *tls.Config {
	t.Helper()
	k, err := pki.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: id, Organization: []string{"Edgeweir Node"}}, DNSNames: []string{id}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca.Cert, &k.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, RootCAs: ca.Pool(), ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{hopALPN}}
}

func TestL4Gateway(t *testing.T) {
	ca, err := pkitest.NewCA("l4")
	if err != nil {
		t.Fatal(err)
	}
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		for {
			c, e := origin.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	d, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, a, e := d.ReadFrom(buf)
			if e != nil {
				return
			}
			d.WriteTo(buf[:n], a)
		}
	}()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint32(probe.Addr().(*net.TCPAddr).Port)
	probe.Close()
	var l1, l2 l4Gateway
	defer l1.close()
	defer l2.close()
	path := t.TempDir() + "/hop"
	policy, _, _ := configir.NewAddressPolicy([]string{"127.0.0.1/32"})
	setup := func(g *l4Gateway, id string, listen, direct bool) {
		h := &nodev1.L4Relay{Port: port, ClientIds: []string{"first", "second"}, DirectAllowed: direct}
		if listen {
			h.Peers = []*nodev1.L4RelayPeer{{Id: "second", Address: "127.0.0.1"}}
		}
		table := &dataplane.L4Table{Revision: 1, ContentHash: "test"}
		for _, proto := range []string{"tcp", "udp"} {
			o := origin.Addr().(*net.TCPAddr).Port
			if proto == "udp" {
				o = d.LocalAddr().(*net.UDPAddr).Port
			}
			table.Apps = append(table.Apps, configir.L4App{ID: proto, Protocol: proto, Port: 39090, IdleTimeout: 3, ConnectTimeoutMS: 2000, Hop: h, Origins: []configir.L4Origin{{ID: "origin", Address: "127.0.0.1", Port: uint32(o)}}})
		}
		p := &hopPlan{id: id, table: table, tls: hopCert(t, ca, id), policy: policy}
		change, e := g.stage(p, path, "", port, g == &l1, g == &l2 && listen, g == &l2 && listen)
		if e != nil {
			t.Fatal(e)
		}
		change(true)
	}
	setup(&l2, "second", true, false)
	setup(&l1, "first", true, false)
	req := hopRequest{Revision: 1, Hash: "test", Port: 39090, App: "tcp", Protocol: "tcp", Origin: "origin", Source: "192.0.2.1"}
	for _, wrong := range []struct {
		peer string
		r    hopRequest
	}{{"second", req}, {"foreign", req}, {"first", func() hopRequest { r := req; r.Revision++; return r }()}, {"first", func() hopRequest { r := req; r.Port++; return r }()}} {
		if _, _, ok := l2.live.Load().authorize(wrong.r, wrong.peer, false); ok {
			t.Fatal("unauthorized hop")
		}
	}
	dial := func() net.Conn {
		c, e := net.DialTimeout("unix", path, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(4 * time.Second))
		return c
	}
	tcp := dial()
	if e := sendHop(tcp, req); e != nil {
		t.Fatal(e)
	}
	echo := func(c net.Conn, data string) {
		if _, e := io.WriteString(c, data); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, 2048)
		n, e := c.Read(got)
		if e != nil || string(got[:n]) != data {
			t.Fatalf("echo %d/%d: %v", n, len(data), e)
		}
	}
	echo(tcp, "one")
	ctrl := dial()
	u := req
	u.Protocol = "udp"
	u.App = "udp"
	if e := json.NewEncoder(ctrl).Encode(u); e != nil {
		t.Fatal(e)
	}
	line, e := bufio.NewReader(ctrl).ReadString('\n')
	if e != nil {
		t.Fatal(e)
	}
	udpPort, e := strconv.Atoi(line[:len(line)-1])
	if e != nil {
		t.Fatal(e)
	}
	udp, e := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", udpPort))
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(4 * time.Second))
	echo(udp, "first")
	echo(udp, string(make([]byte, 1150)))
	setup(&l2, "second", false, false)
	setup(&l1, "first", false, false)
	echo(tcp, "two")
	echo(udp, "last")
	if sendHop(dial(), req) == nil {
		t.Fatal("required relay bypassed")
	}
	setup(&l1, "first", false, true)
	direct := dial()
	if e := sendHop(direct, req); e != nil {
		t.Fatal(e)
	}
	echo(direct, "direct")
	// A silent TCP listener takes the handshake budget, but leaves time
	// for direct dialing. A mandatory path must still fail closed.
	stalled, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	setup(&l1, "first", true, true)
	recovered := dial()
	if err := sendHop(recovered, req); err != nil {
		t.Fatal(err)
	}
	echo(recovered, "recovered")
	var l2Bytes, fallback uint64
	for _, s := range l2.drain(true) {
		l2Bytes += s.RelayBytes
		if s.BytesSent+s.BytesReceived != 0 {
			t.Fatal("duplicate billable bytes")
		}
	}
	for _, s := range l1.drain(true) {
		fallback += s.DirectFallbacks
	}
	if l2Bytes != 2*(3+3+5+1150+4) || fallback != 2 {
		t.Fatalf("relay bytes %d, fallbacks %d", l2Bytes, fallback)
	}
	t.Logf("two node mTLS/QUIC relay bytes=%d, direct fallback=%d", l2Bytes, fallback)
}
func TestL4UDPBudget(t *testing.T) {
	var g l4Gateway
	now := time.Now()
	k := udpKey{"a", "192.0.2.1", true}
	if !g.allowPacket(k, 300, 500, 400, now) || g.allowPacket(k, 101, 500, 400, now) || !g.allowPacket(k, 101, 500, 400, now.Add(2*time.Millisecond)) {
		t.Fatal("incorrect datagram admission")
	}
}
