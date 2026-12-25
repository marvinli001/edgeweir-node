package hostinfo

import (
	"fmt"
	"testing"
	"testing/fstest"
)

func reloadMemoryFS() fstest.MapFS {
	f := fstest.MapFS{}
	put := func(name, value string) { f[name] = &fstest.MapFile{Data: []byte(value)} }
	put("proc/meminfo", "MemTotal: 962560 kB\nMemAvailable: 262144 kB\nSwapFree: 8388608 kB\n")
	put("proc/self/cgroup", "0::/slice/node\n")
	put("proc/self/mountinfo", "10 9 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
	for _, dir := range []string{"", "/slice", "/slice/node"} {
		base := "sys/fs/cgroup" + dir + "/"
		put(base+"memory.max", "max")
		put(base+"memory.high", "max")
		put(base+"memory.current", "0")
		put(base+"memory.stat", "file 0\nshmem 0\ninactive_file 0\nfile_dirty 0\nfile_writeback 0\n")
		put(base+"memory.pressure", "some avg10=0.00 total=0\nfull avg10=0.00 total=0\n")
	}
	return f
}

func TestReloadMemoryHeadroom(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     map[string]string
		total      uint64
		available  uint64
		reclaim    uint64
		incomplete bool
	}{
		{name: "host without double deduction", total: 940, available: 256},
		{name: "clean inactive file cache", change: map[string]string{
			"sys/fs/cgroup/slice/node/memory.max":     "943718400",
			"sys/fs/cgroup/slice/node/memory.current": "891289600",
			"sys/fs/cgroup/slice/node/memory.stat":    "file 314572800\nshmem 209715200\ninactive_file 104857600\nfile_dirty 16777216\nfile_writeback 4194304\n",
		}, total: 900, available: 90, reclaim: 40},
		{name: "ancestor includes siblings", change: map[string]string{
			"sys/fs/cgroup/slice/memory.max":          "838860800",
			"sys/fs/cgroup/slice/memory.current":      "817889280",
			"sys/fs/cgroup/slice/node/memory.max":     "943718400",
			"sys/fs/cgroup/slice/node/memory.current": "104857600",
		}, total: 800, available: 20},
		{name: "high is admission budget", change: map[string]string{
			"sys/fs/cgroup/slice/memory.high":    "524288000",
			"sys/fs/cgroup/slice/memory.current": "503316480",
		}, total: 940, available: 20},
		{name: "shmem and dirty are not credited", change: map[string]string{
			"sys/fs/cgroup/slice/node/memory.max":     "943718400",
			"sys/fs/cgroup/slice/node/memory.current": "891289600",
			"sys/fs/cgroup/slice/node/memory.stat":    "file 314572800\nshmem 293601280\ninactive_file 104857600\nfile_dirty 20971520\n",
		}, total: 900, available: 50},
		{name: "over limit does not underflow", change: map[string]string{
			"sys/fs/cgroup/slice/node/memory.max":     "524288000",
			"sys/fs/cgroup/slice/node/memory.current": "545259520",
			"sys/fs/cgroup/slice/node/memory.stat":    "file 20971520\nshmem 0\ninactive_file 20971520\n",
		}, total: 500, available: 0, reclaim: 10},
		{name: "zero is a real limit", change: map[string]string{
			"sys/fs/cgroup/slice/node/memory.max": "0",
		}, total: 0, available: 0},
		{name: "unreadable current", change: map[string]string{
			"sys/fs/cgroup/slice/node/memory.max":     "943718400",
			"sys/fs/cgroup/slice/node/memory.current": "invalid",
		}, total: 900, available: 256, incomplete: true},
		{name: "available is not free plus swap", change: map[string]string{
			"proc/meminfo": "MemTotal: 962560 kB\nMemFree: 262144 kB\nSwapFree: 8388608 kB\n",
		}, total: 940, available: 0, incomplete: true},
		{name: "overflowing limit", change: map[string]string{
			"sys/fs/cgroup/slice/memory.max": "18446744073709551616",
		}, total: 940, available: 256, incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := reloadMemoryFS()
			for name, value := range tc.change {
				f[name] = &fstest.MapFile{Data: []byte(value)}
			}
			got := readReloadMemory(f)
			if got.Total != tc.total<<20 || got.Available != tc.available<<20 || got.Reclaimable != tc.reclaim<<20 || got.Complete == tc.incomplete {
				t.Fatalf("snapshot = %+v", got)
			}
		})
	}
}

func TestReloadMemoryRootAndPSI(t *testing.T) {
	f := reloadMemoryFS()
	delete(f, "sys/fs/cgroup/memory.max")
	delete(f, "sys/fs/cgroup/memory.high")
	f["sys/fs/cgroup/slice/memory.pressure"].Data = []byte("some avg10=12.5 total=2\nfull avg10=0.2 total=1\n")
	f["proc/pressure/memory"] = &fstest.MapFile{Data: []byte("some avg10=3 total=1\nfull avg10=1.25 total=1\n")}
	got := readReloadMemory(f)
	if !got.Complete || !got.PressureKnown || got.SomeAvg10 != 12.5 || got.FullAvg10 != 1.25 {
		t.Fatalf("snapshot = %+v", got)
	}
	delete(f, "sys/fs/cgroup/slice/memory.max")
	if got := readReloadMemory(f); got.Complete {
		t.Fatal("missing ancestor metric was silently ignored")
	}
}

func TestReloadMemoryHighBudget(t *testing.T) {
	for _, tc := range []struct {
		name, dir              string
		high, total, available uint64
		hard                   bool
	}{
		{name: "ancestor high without hard limit", dir: "slice", high: 940, total: 8192, available: 20},
		{name: "leaf high without hard limit", dir: "slice/node", high: 940, total: 8192, available: 20},
		{name: "zero throttling budget", dir: "slice", high: 0, total: 8192, available: 0},
		{name: "high plus hard limit", dir: "slice", high: 940, total: 2048, available: 20, hard: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := reloadMemoryFS()
			f["proc/meminfo"].Data = []byte("MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\nSwapFree: 8388608 kB\n")
			base := "sys/fs/cgroup/" + tc.dir + "/"
			f[base+"memory.high"].Data = []byte(fmt.Sprint(tc.high << 20))
			f[base+"memory.current"].Data = []byte(fmt.Sprint(920 << 20))
			if tc.hard {
				f["sys/fs/cgroup/slice/node/memory.max"].Data = []byte(fmt.Sprint(tc.total << 20))
			}
			got := readReloadMemory(f)
			if !got.Complete || !got.HighLimited || got.CgroupHigh != tc.high<<20 ||
				got.Total != tc.total<<20 || got.Limited != tc.hard || got.Available != tc.available<<20 {
				t.Fatalf("throttling budget was lost or treated as hard RAM: %+v", got)
			}
		})
	}
}

func TestCgroupMemoryMount(t *testing.T) {
	for _, tc := range []struct{ root, point, group, want string }{
		{"/", "/sys/fs/cgroup", "/slice/node", "sys/fs/cgroup/slice/node"},
		{"/slice", "/cgroup", "/slice/node", "cgroup/node"},
		{"/slice/node", "/cgroup", "/slice/node", "cgroup"},
		{"/slice/node", "/cgroup", "/", "cgroup"},
		{"/", `/cg\040space`, "/node", "cg space/node"},
		{"/other", "/cgroup", "/slice/node", ""},
	} {
		_, got := cgroupMemoryMount(fmt.Sprintf("10 9 0:1 %s %s rw - cgroup2 cgroup rw\n", tc.root, tc.point), tc.group)
		if got != tc.want {
			t.Fatalf("%+v: dir=%q", tc, got)
		}
	}
	raw := "10 9 0:1 /slice/node /bound rw - cgroup2 cgroup rw\n11 9 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
	if _, dir := cgroupMemoryMount(raw, "/slice/node"); dir != "sys/fs/cgroup/slice/node" {
		t.Fatal("bind mount hid visible ancestors")
	}
}
