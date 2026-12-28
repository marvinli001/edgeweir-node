package sidecar

import (
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Called on the locked exec thread after dropping privileges. Require
// Landlock ABI 6 (abstract sockets, signals, device ioctls and truncation).
func restrictFiles(s *Spec) error {
	const (
		read  = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
		run   = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE
		write = unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE |
			unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
			unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE
	)
	attr := unix.LandlockRulesetAttr{
		Access_fs: (unix.LANDLOCK_ACCESS_FS_IOCTL_DEV << 1) - 1,
		Scoped:    unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL,
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return errno
	}
	defer unix.Close(int(fd))
	allow := func(path string, rights uint64) error {
		p, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(p)
		rule := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(p)}
		if _, _, err := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); err != 0 {
			return err
		}
		return nil
	}
	for _, path := range []string{"/usr/lib", "/lib", "/lib64", "/usr/lib64"} {
		if err := allow(path, run|read); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	for _, path := range []string{"/proc/self/status", "/proc/self/cgroup", "/dev/urandom"} {
		if err := allow(path, unix.LANDLOCK_ACCESS_FS_READ_FILE); err != nil {
			return err
		}
	}
	if err := allow(s.Binary, run); err != nil {
		return err
	}
	if err := allow(s.Cgroup, read); err != nil {
		return err
	}
	if err := allow(s.DataDir, read); err != nil {
		return err
	}
	if err := allow(s.SocketDir, unix.LANDLOCK_ACCESS_FS_MAKE_SOCK|unix.LANDLOCK_ACCESS_FS_REMOVE_FILE); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if unix.Statfs(s.Dir, &fs) != nil || fs.Type != unix.TMPFS_MAGIC || fs.Blocks == 0 || fs.Files == 0 {
		return errors.New("state must be on a bounded tmpfs")
	}
	if err := allow(s.Dir, read|write); err != nil {
		return err
	}
	if dir := s.ReadOnlyDir; dir != "" {
		var st unix.Stat_t
		if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir ||
			unix.Stat(dir, &st) != nil || st.Mode != unix.S_IFDIR|0o500 || st.Uid != uint32(s.UID) ||
			unix.Statfs(dir, &fs) != nil || fs.Type != unix.TMPFS_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
			return fmt.Errorf("need a private read-only tmpfs directory owned by uid %d", s.UID)
		}
		if err := allow(dir, read); err != nil {
			return err
		}
	}
	if _, _, err := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); err != 0 {
		return err
	}
	return nil
}
