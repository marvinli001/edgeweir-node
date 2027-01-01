//go:build linux

package agent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/marvinli001/edgeweir-node/internal/sidecar"
)

func sidecarPeer(conn net.Conn, pid int) bool {
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	err = raw.Control(func(fd uintptr) {
		peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && peer != nil && int(peer.Pid) == pid
}

// sidecarProcAttr puts the sandbox helper (and the sidecar it becomes) in
// a process group of its own, killed when the agent dies.
func sidecarProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

func isCgroupV2(dir string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(dir, &fs) == nil && fs.Type == unix.CGROUP2_SUPER_MAGIC
}

// Landlock and the seccomp filter are applied by the locked exec thread
// before the listener can exist. Both survive exec and cannot be relaxed.
// Pin the allowed directory inodes and check the live credentials as well.
func siteGuard(spec sidecar.Spec, sock string) (func(int) bool, error) {
	dirs := map[string]os.FileInfo{}
	for _, path := range []string{spec.IdentityDir, spec.Dir, spec.DataDir, spec.SocketDir, spec.ReadOnlyDir, spec.Cgroup} {
		if path == "" {
			continue
		}
		real, err := filepath.EvalSymlinks(path)
		st, statErr := os.Stat(path)
		if err != nil || real != path || statErr != nil || !st.IsDir() {
			return nil, fmt.Errorf("invalid site directory %s", path)
		}
		dirs[path] = st
	}
	return func(pid int) bool {
		for path, before := range dirs {
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				return false
			}
			old, now := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
			if old.Uid != now.Uid || old.Gid != now.Gid {
				return false
			}
		}
		if spec.ReadOnlyDir != "" {
			var fs unix.Statfs_t
			if unix.Statfs(spec.ReadOnlyDir, &fs) != nil || fs.Type != unix.TMPFS_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
				return false
			}
		}
		st, err := os.Lstat(sock)
		if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0067 != 0060 || st.Sys().(*syscall.Stat_t).Uid != uint32(spec.UID) || st.Sys().(*syscall.Stat_t).Gid != uint32(spec.GID) {
			return false
		}
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			return false
		}
		fields := map[string]string{}
		for line := range strings.SplitSeq(string(raw), "\n") {
			k, v, _ := strings.Cut(line, ":")
			fields[k] = strings.TrimSpace(v)
		}
		for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb", "CapBnd"} {
			if fields[k] != "0000000000000000" {
				return false
			}
		}
		for k, n := range map[string]int{"Uid": spec.UID, "Gid": spec.GID} {
			if fields[k] != fmt.Sprintf("%d\t%d\t%d\t%d", n, n, n, n) {
				return false
			}
		}
		return fields["Groups"] == strconv.Itoa(spec.GID) && fields["NoNewPrivs"] == "1" && fields["Seccomp"] == "2" && fields["TracerPid"] == "0" &&
			fields["PPid"] == strconv.Itoa(os.Getpid()) && (strings.HasPrefix(fields["State"], "S ") || strings.HasPrefix(fields["State"], "R "))
	}, nil
}
