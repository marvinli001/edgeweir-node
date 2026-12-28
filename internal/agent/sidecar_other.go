//go:build unix && !linux

package agent

import (
	"net"
	"syscall"

	"github.com/marvinli001/edgeweir-node/internal/sidecar"
)

func sidecarPeer(net.Conn, int) bool { return false }

func sidecarProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func isCgroupV2(string) bool                                 { return false }
func siteGuard(sidecar.Spec, string) (func(int) bool, error) { return nil, sidecar.ErrUnsupported }
