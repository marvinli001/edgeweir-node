package hostinfo

import (
	"io/fs"
	"math"
	"os"
	"path"
	"strconv"
	"strings"
)

// ReloadMemory describes RAM headroom, without counting swap. Available is
// the minimum of MemAvailable and each visible cgroup v2 ancestor's budget.
type ReloadMemory struct {
	Total, Available, HostAvailable, CgroupAvailable, Reclaimable uint64
	CgroupLimit, CgroupCurrent                                    uint64
	// CgroupHigh is the lowest finite throttling budget, not a hard RAM limit.
	CgroupHigh                       uint64
	SomeAvg10, FullAvg10             float64
	Complete, PressureKnown, Limited bool
	HighLimited                      bool
}

func ReadReloadMemory() ReloadMemory { return readReloadMemory(os.DirFS("/")) }

func readReloadMemory(root fs.FS) ReloadMemory {
	var s ReloadMemory
	raw, err := fs.ReadFile(root, "proc/meminfo")
	mem := memoryValues(raw)
	total, totalOK := mem["MemTotal:"]
	available, availableOK := mem["MemAvailable:"]
	s.Total, s.HostAvailable = total, available
	s.Complete = err == nil && totalOK && total > 0 && availableOK && available <= total
	s.Available, s.CgroupAvailable = available, available
	s.readPressure(root, "proc/pressure/memory")

	raw, err = fs.ReadFile(root, "proc/self/cgroup")
	if err != nil {
		s.Complete = false
		return s
	}
	group := ""
	for line := range strings.SplitSeq(string(raw), "\n") {
		if name, ok := strings.CutPrefix(line, "0::/"); ok {
			group = path.Clean("/" + name)
			break
		}
	}
	if group == "" {
		return s // No unified hierarchy.
	}
	raw, err = fs.ReadFile(root, "proc/self/mountinfo")
	mount, dir := cgroupMemoryMount(string(raw), group)
	if err != nil || mount == "" {
		s.Complete = false
		return s
	}
	for {
		s.readPressure(root, path.Join(dir, "memory.pressure"))
		for _, name := range []string{"memory.max", "memory.high"} {
			raw, err := fs.ReadFile(root, path.Join(dir, name))
			// The real hierarchy root has no memory controller limits.
			if dir == mount && os.IsNotExist(err) {
				continue
			}
			limit, finite, valid := memoryLimit(raw)
			if err != nil || !valid {
				s.Complete = false
				continue
			}
			if !finite {
				continue
			}
			if name == "memory.max" {
				if (!s.Limited && s.Total == 0) || limit < s.Total {
					s.Total = limit
				}
				s.Limited = true
			} else {
				if !s.HighLimited || limit < s.CgroupHigh {
					s.CgroupHigh = limit
				}
				s.HighLimited = true
			}
			currentRaw, currentErr := fs.ReadFile(root, path.Join(dir, "memory.current"))
			current, currentErrParse := strconv.ParseUint(strings.TrimSpace(string(currentRaw)), 10, 64)
			statRaw, statErr := fs.ReadFile(root, path.Join(dir, "memory.stat"))
			stat := memoryValues(statRaw)
			file, fileOK := stat["file"]
			shmem, shmemOK := stat["shmem"]
			inactive, inactiveOK := stat["inactive_file"]
			if currentErr != nil || currentErrParse != nil || statErr != nil || !fileOK || !shmemOK || !inactiveOK {
				s.Complete = false
				continue
			}
			// memory.stat's file includes shmem. Credit only half of clean,
			// inactive file pages: reclaim is neither immediate nor assured.
			reclaim := min(inactive, subtractMemory(file, shmem))
			reclaim = subtractMemory(reclaim, stat["file_dirty"])
			reclaim = subtractMemory(reclaim, stat["file_writeback"]) / 2
			budget := subtractMemory(limit, subtractMemory(current, reclaim))
			if budget < s.CgroupAvailable {
				s.CgroupAvailable, s.Reclaimable = budget, reclaim
				s.CgroupLimit, s.CgroupCurrent = limit, current
			}
		}
		if dir == mount {
			break
		}
		dir = path.Dir(dir)
	}
	// Host MemAvailable already accounts for host reclaimable memory.
	// Cgroup usage is not subtracted from it a second time.
	s.Available = min(s.HostAvailable, s.CgroupAvailable)
	return s
}

func subtractMemory(a, b uint64) uint64 {
	if b >= a {
		return 0
	}
	return a - b
}

func memoryLimit(raw []byte) (uint64, bool, bool) {
	value := strings.TrimSpace(string(raw))
	if value == "max" {
		return 0, false, true
	}
	n, err := strconv.ParseUint(value, 10, 64)
	return n, true, err == nil
}

func memoryValues(raw []byte) map[string]uint64 {
	values := make(map[string]uint64)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) > 2 && fields[2] == "kB" {
			if n > math.MaxUint64/1024 {
				continue
			}
			n *= 1024
		}
		values[fields[0]] = n
	}
	return values
}

func cgroupMemoryMount(raw, group string) (mount, dir string) {
	best := -1
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for line := range strings.SplitSeq(raw, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, kind := strings.Fields(left), strings.Fields(right)
		if !ok || len(fields) < 6 || len(kind) == 0 || kind[0] != "cgroup2" {
			continue
		}
		base, point := unescape.Replace(fields[3]), unescape.Replace(fields[4])
		relative := group
		switch {
		case base == "/" || group == "/":
		case group == base:
			relative = "/"
		case strings.HasPrefix(group, base+"/"):
			relative = strings.TrimPrefix(group, base)
		default:
			continue
		}
		// Prefer the widest mount so a bind mount cannot hide ancestors.
		if best < 0 || len(base) < best {
			best = len(base)
			mount = strings.TrimPrefix(path.Clean(point), "/")
			dir = path.Join(mount, relative)
		}
	}
	return mount, dir
}

func (s *ReloadMemory) readPressure(root fs.FS, name string) {
	raw, err := fs.ReadFile(root, name)
	if err != nil {
		return // PSI can be disabled by the kernel.
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || (fields[0] != "some" && fields[0] != "full") {
			continue
		}
		for _, field := range fields[1:] {
			value, ok := strings.CutPrefix(field, "avg10=")
			if !ok {
				continue
			}
			n, err := strconv.ParseFloat(value, 64)
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 100 {
				continue
			}
			s.PressureKnown = true
			if fields[0] == "some" {
				s.SomeAvg10 = max(s.SomeAvg10, n)
			} else {
				s.FullAvg10 = max(s.FullAvg10, n)
			}
		}
	}
}
