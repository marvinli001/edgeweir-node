package hostinfo

import (
	"bytes"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/marvinli001/edgeweir-node/internal/metrics"
)

// EffectiveMemory is physical RAM capped by the process's cgroup v2 and
// its ancestors. Swap and the current free memory do not size the node.
// Zero means neither source is available.
func EffectiveMemory() uint64 {
	return effectiveMemory(os.DirFS("/"))
}

func effectiveMemory(root fs.FS) uint64 {
	meminfo, _ := fs.ReadFile(root, "proc/meminfo")
	total, _, _ := metrics.ParseMeminfo(bytes.NewReader(meminfo))
	group := "/"
	if raw, err := fs.ReadFile(root, "proc/self/cgroup"); err == nil {
		for line := range strings.SplitSeq(string(raw), "\n") {
			if name, ok := strings.CutPrefix(line, "0::/"); ok {
				group = path.Clean("/" + name)
				break
			}
		}
	}
	for ; ; group = path.Dir(group) {
		raw, err := fs.ReadFile(root, path.Join("sys/fs/cgroup", group, "memory.max"))
		if err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil && n > 0 && (total == 0 || n < total) {
				total = n
			}
		}
		if group == "/" {
			return total
		}
	}
}
