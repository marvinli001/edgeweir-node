package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/marvinli001/edgeweir-node/internal/configir"
)

func receiptServer(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	pid := 0
	if runtime.GOOS == "linux" {
		pid = os.Getpid()
		if sidecarGet(t.Context(), unixHTTPClient(path, 0, pid+1), "/status") != nil {
			t.Fatal("accepted another process's socket")
		}
	}
	return unixHTTPClient(path, 0, pid)
}

func TestSidecarReceipts(t *testing.T) {
	const status = `{"revision":17,"receipts":1,"loaded":{}}`
	e := configir.Extension{ID: "sample", SHA256: "abc", State: "loaded", Enabled: true, Dir: "/dir"}
	plan := &configir.Plan{Revision: 17}
	hash := strings.Repeat("ab", 32)
	var items []string
	for i := range 512 {
		id := fmt.Sprintf("01234567-89ab-cdef-0123-%012d", i)
		plan.Sites = append(plan.Sites, configir.Site{ID: id, Extensions: []configir.SiteExtension{{
			ID: e.ID, Data: []configir.ExtensionDataItem{{SHA256: hash}},
		}}})
		items = append(items, fmt.Sprintf(`{"site":"%s","sha256":"%s","failed":%t}`, id, hash, i == 0))
	}
	items[1] = strings.Replace(items[1], `"`+hash+`"`, "null", 1)
	client := receiptServer(t, func(w http.ResponseWriter, req *http.Request) {
		var i int
		if _, err := fmt.Sscanf(req.RequestURI, "/receipts?offset=%d&limit=64", &i); err != nil || i >= 512 {
			http.Error(w, "bad page", 400)
			return
		}
		fmt.Fprintf(w, `{"revision":17,"total":512,"items":[%s]}`, strings.Join(items[i:i+64], ","))
	})
	r := readSidecarReceipts(t.Context(), client, []byte(status))
	if r == nil || len(r.loaded) != 510 || !r.matches(plan, e.ID) {
		t.Fatal("missing or incorrect receipts")
	}
	p := &sidecarProc{sha: e.SHA256, ready: true, state: "running", status: json.RawMessage(status), receipts: r}
	a := &Agent{ext: extRuntime{sidecars: map[string]*sidecarProc{e.ID: p}}}
	check := func(want bool) {
		t.Helper()
		raw := a.sidecarDetails(plan, e, true)
		if len(raw) > 65536 || strings.Contains(raw, `"receipts":{`) != want || !json.Valid([]byte(raw)) {
			t.Fatalf("wrong details, length %d, want receipts %v", len(raw), want)
		}
	}
	check(true)
	plan.Sites[2].Extensions[0].Data[0].SHA256 = "changed"
	check(false)
	plan.Sites[2].Extensions[0].Data[0].SHA256 = hash
	plan.Revision++
	check(false)
	plan.Revision--
	plan.Sites[0].ID = "unexpected"
	check(false)
	plan.Sites[0].ID = "01234567-89ab-cdef-0123-000000000000"
	p.ready = false
	check(false)
}

func TestInvalidSidecarReceipts(t *testing.T) {
	const status = `{"revision":17,"receipts":1}`
	const item = `{"site":"01234567-89ab-cdef-0123-000000000000","failed":false,"sha256":null}`
	const page = `{"revision":17,"total":1,"items":[` + item + `]}`
	for _, body := range []string{
		strings.Replace(page, "17", "18", 1),
		strings.Replace(page, "17", `18,"revision":17`, 1),
		strings.Replace(page, ":1,", ":513,", 1),
		strings.Replace(page, ":1,", ":2,", 1),
		strings.Replace(page, "null", `"bad"`, 1),
		strings.Replace(page, "false", "null", 1),
		strings.Replace(page, "89ab", "89AB", 1),
		strings.Replace(strings.Replace(page, ":1,", ":2,", 1), item, item+","+item, 1),
		page + strings.Repeat(" ", 16<<10),
	} {
		client := receiptServer(t, func(w http.ResponseWriter, req *http.Request) { fmt.Fprint(w, body) })
		if readSidecarReceipts(t.Context(), client, []byte(status)) != nil {
			t.Errorf("accepted %.160s", body)
		}
	}
}

func TestSidecarStatusProjection(t *testing.T) {
	got := numericStatus([]byte(`{"revision":4,"receipts":1,"diagnostic":"hidden","hidden":0,"protocol":"hidden"}`))
	if string(got) != `{"receipts":1,"revision":4}` {
		t.Fatal("unexpected strict status fields")
	}
}

func TestSidecarLimitDrift(t *testing.T) {
	dir := t.TempDir()
	s := &configir.ExtensionSidecar{MemoryMB: 64, TasksMax: 8}
	settings := sidecarLimits(s, true)
	settings["cgroup.procs"] = "9"
	for name, value := range settings {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !sidecarLimitsIntact(dir, 9, s) || sidecarLimitsIntact(dir, 10, s) {
		t.Fatal("process membership")
	}
	if err := os.Remove(filepath.Join(dir, "memory.swap.max")); err != nil || sidecarLimitsIntact(dir, 9, s) {
		t.Fatal("missing swap limit")
	}
}
