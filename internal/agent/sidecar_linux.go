//go:build linux

package agent

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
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
