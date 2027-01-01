//go:build linux

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Supported reports whether this platform can isolate sidecars.
func Supported() bool { return runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" }

func execSandboxed(s *Spec) error {
	runtime.LockOSThread()
	parent := os.Getppid()
	isolated := s.IdentityDir != ""
	if isolated && s.Cgroup == "" {
		return fmt.Errorf("isolated sidecars require cgroup v2")
	}
	if s.UID <= 0 || s.GID <= 0 {
		return fmt.Errorf("refusing to run as uid %d gid %d", s.UID, s.GID)
	}
	// Into the sidecar's cgroup while still privileged.
	if s.Cgroup != "" {
		if err := os.WriteFile(filepath.Join(s.Cgroup, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0); err != nil {
			return fmt.Errorf("cgroup: %w", err)
		}
	}
	limits := []struct {
		res int
		val uint64
	}{
		{unix.RLIMIT_CORE, 0},
		{unix.RLIMIT_NOFILE, 65536},
	}
	if s.Cgroup == "" {
		limits = append(limits, struct {
			res int
			val uint64
		}{unix.RLIMIT_DATA, s.MemoryBytes}, struct {
			res int
			val uint64
		}{unix.RLIMIT_NPROC, s.Tasks})
	}
	for _, l := range limits {
		if l.val == 0 && l.res != unix.RLIMIT_CORE {
			continue
		}
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.val, Max: l.val}); err != nil {
			return fmt.Errorf("rlimit %d: %w", l.res, err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("dumpable: %w", err)
	}
	if err := os.Chdir(s.Dir); err != nil {
		return err
	}
	if s.PerSite {
		for cap := uintptr(0); ; cap++ {
			err := unix.Prctl(unix.PR_CAPBSET_DROP, cap, 0, 0, 0)
			if err == unix.EINVAL {
				break
			}
			if err != nil {
				return fmt.Errorf("drop bounding capability %d: %w", cap, err)
			}
		}
	}
	// The sidecar user only: no supplementary groups, no capabilities left
	// after the switch from root.
	if err := syscall.Setgroups([]int{s.GID}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setresgid(s.GID, s.GID, s.GID); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setresuid(s.UID, s.UID, s.UID); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return fmt.Errorf("still privileged after the switch")
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var empty [2]unix.CapUserData
	if err := unix.Capset(&hdr, &empty[0]); err != nil {
		return fmt.Errorf("clear capabilities: %w", err)
	}
	// Credential changes clear the death signal set by the parent.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil || os.Getppid() != parent {
		return fmt.Errorf("cannot tie sidecar lifetime to agent")
	}
	if isolated && unix.Access(s.IdentityDir, unix.X_OK) != unix.EACCES {
		return fmt.Errorf("cannot verify node state isolation")
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if isolated {
		if err := restrictFiles(s); err != nil {
			return fmt.Errorf("sidecar filesystem isolation: %w", err)
		}
	}
	prog := filter(isolated, s.PerSite)
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&fprog)), 0, 0); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	// Sockets and files are guarded by their directories (the sidecar's
	// socket directory is nginx's and the sidecar group's only).
	unix.Umask(0o007)
	return syscall.Exec(s.Binary, append([]string{s.Binary}, s.Args...), s.Env)
}
