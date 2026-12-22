package hostinfo

import (
	"testing"
	"testing/fstest"
)

func TestEffectiveMemory(t *testing.T) {
	for _, tc := range []struct {
		name, meminfo, root, parent, service string
		want                                 uint64
	}{
		{"physical", "MemTotal: 442368 kB\nSwapTotal: 999999 kB", "max", "", "", 432 << 20},
		{"container", "MemTotal: 8388608 kB", "536870912", "", "", 512 << 20},
		{"systemd", "MemTotal: 8388608 kB", "max", "1073741824", "402653184", 384 << 20},
		{"inherited", "", "", "536870912", "max", 512 << 20},
		{"larger limit", "MemTotal: 524288 kB", "1073741824", "", "", 512 << 20},
		{"unknown", "MemFree: 128 kB", "max", "", "invalid", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fstest.MapFS{
				"proc/meminfo":                                       {Data: []byte(tc.meminfo)},
				"proc/self/cgroup":                                   {Data: []byte("0::/system.slice/node.service\n")},
				"sys/fs/cgroup/memory.max":                           {Data: []byte(tc.root)},
				"sys/fs/cgroup/system.slice/memory.max":              {Data: []byte(tc.parent)},
				"sys/fs/cgroup/system.slice/node.service/memory.max": {Data: []byte(tc.service)},
			}
			if got := effectiveMemory(root); got != tc.want {
				t.Fatalf("effective memory = %d, want %d", got, tc.want)
			}
		})
	}
}
