package hostinfo

import (
	"bufio"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
)

// ProcessMemory aggregates only known members of the node's process tree.
// Bytes exclude unreadable processes, which remain visible in Unavailable.
type ProcessMemory struct {
	Role              string
	Processes         int
	Unavailable       int
	PSS, PrivateDirty uint64
	State             string
}

// ReadProcessMemory is called under the activation lock, with no live precheck.
// A zero master PID never triggers process discovery.
func ReadProcessMemory(masterPID int, supervised bool) []ProcessMemory {
	return readProcessMemory(os.DirFS("/"), os.Getpid(), masterPID, supervised)
}

func readProcessMemory(root fs.FS, agentPID, masterPID int, supervised bool) []ProcessMemory {
	result := []ProcessMemory{
		{Role: "supervisor", State: "unavailable"},
		{Role: "agent", State: "available"},
		{Role: "precheck", State: "absent"},
		{Role: "master", State: "unavailable"},
		{Role: "worker", State: "unavailable"},
		{Role: "helper", State: "unavailable"},
		{Role: "unknown", State: "unavailable"},
	}
	add := func(role int, pid int) {
		s := &result[role]
		s.Processes++
		raw, err := fs.ReadFile(root, procFile(pid, "smaps_rollup"))
		memory := memoryValues(raw)
		pss, pssOK := memory["Pss:"]
		dirty, dirtyOK := memory["Private_Dirty:"]
		if err != nil || !pssOK || !dirtyOK {
			s.Unavailable++
		} else {
			s.PSS += pss
			s.PrivateDirty += dirty
		}
		s.State = "available"
		if s.Unavailable > 0 {
			s.State = "partial"
			if s.Unavailable == s.Processes {
				s.State = "unavailable"
			}
		}
	}
	add(1, agentPID)
	parent, parentOK := processParent(root, agentPID)
	supervisorPID := 0
	if supervised && parentOK && parent > 0 && parent != agentPID {
		args := processArgs(root, parent, 2)
		if len(args) == 2 && path.Base(args[0]) == "edgeweir-node" && args[1] == "supervise" {
			supervisorPID = parent
			add(0, parent)
		}
	}
	masterParent, masterOK := processParent(root, masterPID)
	if masterPID <= 0 || masterPID == agentPID || masterPID == supervisorPID ||
		!masterOK || (masterParent != agentPID && (supervisorPID == 0 || masterParent != supervisorPID)) {
		return result
	}
	add(3, masterPID)
	raw, err := fs.ReadFile(root, procFile(masterPID, "task/"+strconv.Itoa(masterPID)+"/children"))
	if err != nil {
		return result
	}
	for i := 4; i < len(result); i++ {
		result[i].State = "absent"
	}
	seen := map[int]bool{agentPID: true, masterPID: true, supervisorPID: true}
	for field := range strings.FieldsSeq(string(raw)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 || seen[pid] {
			continue
		}
		seen[pid] = true
		parent, ok := processParent(root, pid)
		if !ok || parent != masterPID {
			result[6].Processes++
			result[6].Unavailable++
			result[6].State = "partial"
			if result[6].Unavailable == result[6].Processes {
				result[6].State = "unavailable"
			}
			continue
		}
		role := 6
		if args := processArgs(root, pid, 1); len(args) == 1 {
			switch args[0] {
			case "nginx: worker process", "nginx: worker process is shutting down":
				role = 4
			case "nginx: cache manager process", "nginx: cache loader process",
				"nginx: cache manager process is shutting down", "nginx: cache loader process is shutting down":
				role = 5
			}
		}
		add(role, pid)
	}
	return result
}

func procFile(pid int, name string) string {
	return "proc/" + strconv.Itoa(pid) + "/" + name
}

func processParent(root fs.FS, pid int) (int, bool) {
	if pid <= 0 {
		return 0, false
	}
	raw, err := fs.ReadFile(root, procFile(pid, "status"))
	parent, ok := memoryValues(raw)["PPid:"]
	return int(parent), err == nil && ok
}

// Read only the title (and the supervisor subcommand), never log arguments.
func processArgs(root fs.FS, pid, count int) []string {
	f, err := root.Open(procFile(pid, "cmdline"))
	if err != nil {
		return nil
	}
	defer f.Close()
	r := bufio.NewReader(io.LimitReader(f, 4096))
	var args []string
	for range count {
		value, err := r.ReadString(0)
		if err != nil && err != io.EOF {
			break
		}
		value = strings.TrimSpace(strings.TrimSuffix(value, "\x00"))
		if value == "" {
			break
		}
		args = append(args, value)
		if err != nil {
			break
		}
	}
	return args
}
