package hostinfo

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

func processMemoryFS() fstest.MapFS {
	f := fstest.MapFS{}
	put := func(pid, parent int, title string) {
		f[procFile(pid, "status")] = &fstest.MapFile{Data: fmt.Appendf(nil, "PPid:\t%d\n", parent)}
		f[procFile(pid, "cmdline")] = &fstest.MapFile{Data: []byte(title)}
		f[procFile(pid, "smaps_rollup")] = &fstest.MapFile{Data: []byte("Pss: 10 kB\nPrivate_Dirty: 4 kB\n")}
	}
	put(20, 10, "/release/edgeweir-node\x00run\x00--secret=do-not-log")
	put(10, 1, "/old/edgeweir-node\x00supervise\x00--secret=do-not-log")
	put(30, 20, "nginx: master process secret\x00")
	put(31, 30, "nginx: worker process\x00")
	put(32, 30, "nginx: worker process is shutting down\x00")
	put(33, 30, "nginx: cache manager process\x00")
	put(34, 30, "nginx: cache loader process\x00")
	put(35, 30, "private unknown title\x00")
	f[procFile(30, "task/30/children")] = &fstest.MapFile{Data: []byte("31 32 33 34 35 31")}
	return f
}

func TestProcessMemoryRoles(t *testing.T) {
	got := readProcessMemory(processMemoryFS(), 20, 30, true)
	for i, count := range []int{1, 1, 0, 1, 2, 2, 1} {
		s := got[i]
		if s.Processes != count || s.Unavailable != 0 ||
			s.PSS != uint64(count)*10<<10 || s.PrivateDirty != uint64(count)*4<<10 {
			t.Fatalf("role %s = %+v, want %d processes", s.Role, s, count)
		}
	}
	if got[2].State != "absent" {
		t.Fatal("precheck must be absent outside synchronous preflight")
	}
	raw, _ := json.Marshal(got)
	for _, secret := range []string{"secret", "private unknown title", "nginx:", "/release/"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("process metadata leaked %q", secret)
		}
	}
}

func TestProcessMemoryMissingAndUnrelated(t *testing.T) {
	for _, tc := range []string{"missing rollup", "missing title", "missing child", "unrelated child", "missing children", "unrelated master", "unknown master", "unknown supervisor", "supervisor owned master", "supervisor pid one"} {
		t.Run(tc, func(t *testing.T) {
			f := processMemoryFS()
			master := 30
			switch tc {
			case "missing rollup":
				delete(f, procFile(32, "smaps_rollup"))
			case "missing title":
				delete(f, procFile(32, "cmdline"))
			case "missing child":
				delete(f, procFile(32, "status"))
			case "unrelated child":
				f[procFile(32, "status")].Data = []byte("PPid: 999\n")
			case "missing children":
				delete(f, procFile(30, "task/30/children"))
			case "unrelated master":
				f[procFile(30, "status")].Data = []byte("PPid: 999\n")
			case "unknown master":
				master = 0
			case "unknown supervisor":
				f[procFile(10, "cmdline")].Data = []byte("/bin/shell\x00supervise\x00")
			case "supervisor owned master":
				f[procFile(30, "status")].Data = []byte("PPid: 10\n")
			case "supervisor pid one":
				f[procFile(20, "status")].Data = []byte("PPid: 1\n")
				f[procFile(1, "cmdline")] = f[procFile(10, "cmdline")]
				f[procFile(1, "smaps_rollup")] = f[procFile(10, "smaps_rollup")]
			}
			got := readProcessMemory(f, 20, master, true)
			switch tc {
			case "missing rollup":
				if got[4].State != "partial" || got[4].Unavailable != 1 || got[4].PSS != 10<<10 {
					t.Fatalf("missing rollup counted as memory: %+v", got[4])
				}
			case "missing title":
				if got[4].Processes != 1 || got[6].Processes != 2 {
					t.Fatalf("unknown title misclassified: %+v", got)
				}
			case "missing child", "unrelated child":
				if got[4].Processes != 1 || got[6].Unavailable != 1 {
					t.Fatalf("unconfirmed child sampled: %+v", got)
				}
			case "missing children":
				if got[4].State != "unavailable" || got[4].Processes != 0 {
					t.Fatalf("missing children reported absent: %+v", got)
				}
			case "unrelated master", "unknown master":
				if got[3].State != "unavailable" || got[3].Processes != 0 || got[4].Processes != 0 {
					t.Fatalf("unowned tree sampled: %+v", got)
				}
			case "unknown supervisor":
				if got[0].Processes != 0 || got[0].State != "unavailable" {
					t.Fatalf("unconfirmed parent called supervisor: %+v", got[0])
				}
			case "supervisor owned master":
				if got[3].Processes != 1 {
					t.Fatalf("known supervisor child omitted: %+v", got[3])
				}
			case "supervisor pid one":
				if got[0].Processes != 1 {
					t.Fatalf("container PID 1 supervisor omitted: %+v", got[0])
				}
			}
		})
	}
}
