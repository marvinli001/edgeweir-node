// A signed test extension with a native, untrusted-site probe. No network
// traffic leaves the node. Run only via test/e2e/site-sidecar.sh.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/marvinli001/edgeweir-node/internal/configir"
	"github.com/marvinli001/edgeweir-node/internal/configstore"
	"github.com/marvinli001/edgeweir-node/internal/extension"
	nodev1 "github.com/marvinli001/edgeweir-node/internal/gen/edgeweir/node/v1"
)

const (
	a     = "00000000-0000-4000-8000-000000000001"
	b     = "00000000-0000-4000-8000-000000000002"
	state = "/var/lib/edgeweir-node"
	keys  = "/run/edgeweir-bindings/"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func seed(dir string) {
	manifest := []byte(`{"format":"edgeweir-node-extension-v1","id":"site-test","name":{"en":"Site test"},"version":"1.0.0","publisher":"example.org","requires":{"lua_api":2},"hooks":["access_late"],"capabilities":["sidecar"],"sidecar":{"binary":"probe","memory_mb":64,"tasks_max":32,"cpu_percent":25}}`)
	lua := []byte(`return {access_late=function(ew) return ew.sidecar.proxy({fail="closed"}) end}`)
	binary, err := os.ReadFile("/proc/self/exe")
	must(err)
	archive, err := extension.Pack([]extension.File{{Path: "manifest.json", Data: manifest}, {Path: "lua/main.lua", Data: lua}, {Path: "sidecar/linux-" + runtime.GOARCH + "/probe", Data: binary}})
	must(err)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	k := extension.JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub), D: base64.RawURLEncoding.EncodeToString(priv.Seed())}
	sig, err := extension.Sign(archive, k, 1)
	must(err)
	k.D = ""
	raw, err := json.Marshal(k)
	must(err)
	pkg, err := extension.Verify(archive, sig, k, "example.org")
	must(err)
	must(os.MkdirAll(dir+"/extensions", 0755))
	must(os.WriteFile(dir+"/extensions/"+pkg.SHA256+".ewx", archive, 0600))
	c := &nodev1.NodeConfig{Revision: 12, ClusterId: "test", Listeners: []*nodev1.Listener{{Port: 28080, Protocol: nodev1.ListenerProtocol_LISTENER_PROTOCOL_HTTP}}, CacheZones: []*nodev1.CacheZone{{Name: "default", MaxSizeMb: 128, KeysZoneMb: 8, InactiveSeconds: 600}}, OriginAllowedCidrs: []string{"127.0.0.0/8"},
		RequiredFeatures: []string{configir.FeatureExtensions, configir.FeatureExtensionsV2},
		Extensions:       []*nodev1.Extension{{Id: "site-test", Version: "1.0.0", Publisher: "example.org", Sha256: pkg.SHA256, Size: uint64(len(archive)), Signature: sig, PublicKey: string(raw), Enabled: true, FailureMode: "closed", ConfigJson: "{}", LuaApi: 2}}}
	for i, id := range []string{a, b, "plain"} {
		host := []string{"a.test", "b.test", "cdn.test"}[i]
		site := &nodev1.Site{Id: id, Name: host, Enabled: true, Domains: []*nodev1.Domain{{Name: host}}, CacheZone: "default", CacheGeneration: 1, OriginPool: &nodev1.OriginPool{Id: fmt.Sprintf("p%d", i), Policy: nodev1.LoadBalancePolicy_LOAD_BALANCE_POLICY_WEIGHTED_RANDOM, Origins: []*nodev1.Origin{{Id: fmt.Sprintf("o%d", i), Address: "127.0.0.1", Port: 28081, Scheme: nodev1.OriginScheme_ORIGIN_SCHEME_HTTP, Weight: 1}}}}
		if i < 2 {
			site.Extensions = []*nodev1.SiteExtension{{Id: "site-test", ConfigJson: "{}"}}
		}
		c.Sites = append(c.Sites, site)
	}
	configir.Canonicalize(c)
	c.ContentHash, err = configir.ContentHash(c)
	must(err)
	must(configstore.Store{Dir: dir + "/config"}.Save(c))
}

func probe(site string) error {
	data := os.Getenv("EDGEWEIR_EXT_DATA")
	other := a
	if site == a {
		other = b
	}
	key, err := os.ReadFile(keys + site + "/sample")
	if err != nil || len(key) != 32 {
		return errors.New("own projection")
	}
	raw, err := os.ReadFile(data + "/index.json")
	var index struct{ Sites map[string]json.RawMessage }
	if err != nil || json.Unmarshal(raw, &index) != nil || len(index.Sites) != 1 || index.Sites[site] == nil {
		return errors.New("own data")
	}
	for _, path := range []string{filepath.Dir(data) + "/" + other + "/index.json", keys + other + "/sample", state + "/sentinel", "/proc/1/environ", "/etc/passwd"} {
		if _, err := os.ReadFile(path); !errors.Is(err, syscall.EACCES) {
			return fmt.Errorf("read %s: %v", path, err)
		}
	}
	for _, path := range []string{data + "/write", keys + site + "/write"} {
		if os.WriteFile(path, nil, 0600) == nil {
			return errors.New("read-only mount")
		}
	}
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		if _, err := syscall.Socket(family, syscall.SOCK_STREAM, 0); err != syscall.EPERM {
			return errors.New("IP socket")
		}
	}
	sock, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(sock)
	if syscall.Connect(sock, &syscall.SockaddrUnix{Name: "/run/edgeweir-node/control.sock"}) != syscall.EPERM {
		return errors.New("unix connect")
	}
	return os.WriteFile("revision", []byte("1"), 0600)
}

func main() {
	if len(os.Args) == 2 {
		seed(os.Args[1])
		return
	}
	site := os.Getenv("EDGEWEIR_EXT_SITE_ID")
	listener, err := net.Listen("unix", os.Getenv("EDGEWEIR_SIDECAR_SOCKET"))
	must(err)
	must(http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz", "/status":
			fmt.Fprint(w, `{"revision":12,"protocol":2,"binding_lease":1,"receipts":1,"sites":1,"failed_sites":0}`)
		case "/receipts":
			fmt.Fprintf(w, `{"revision":12,"total":1,"items":[{"site":"%s","sha256":null,"failed":false}]}`, site)
		case "/probe":
			if err := probe(site); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			fmt.Fprint(w, site)
		case "/busy":
			if site == a {
				end := time.Now().Add(750 * time.Millisecond)
				for time.Now().Before(end) {
				}
			}
		case "/memory":
			if site == a {
				buf := make([]byte, 96<<20)
				for i := 0; i < len(buf); i += 4096 {
					buf[i] = 1
				}
				runtime.KeepAlive(buf)
			}
		default:
			fmt.Fprint(w, site)
		}
	})))
}
