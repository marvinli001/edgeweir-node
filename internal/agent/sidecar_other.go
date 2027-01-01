//go:build unix && !linux

package agent

import (
	"net"
	"syscall"
)

func sidecarPeer(net.Conn, int) bool { return false }

func sidecarProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }
