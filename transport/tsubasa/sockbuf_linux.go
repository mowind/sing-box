//go:build linux

package tsubasa

import (
	"syscall"

	"github.com/sagernet/sing/common"
	"golang.org/x/sys/unix"
)

func setUDPSocketBuffers(conn any) int {
	var forcedR, forcedW bool
	var rawConn syscall.RawConn
	if sc, ok := common.Cast[syscall.Conn](conn); ok {
		if rc, err := sc.SyscallConn(); err == nil {
			rawConn = rc
			_ = rc.Control(func(fd uintptr) {
				forcedR = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, udpSocketBuffer) == nil
				forcedW = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, udpSocketBuffer) == nil
			})
		}
	}
	if setter, ok := common.Cast[udpSocketBufferSetter](conn); ok {
		if !forcedR {
			growSocketBuffer(setter.SetReadBuffer)
		}
		if !forcedW {
			growSocketBuffer(setter.SetWriteBuffer)
		}
	}
	var actual int
	if rawConn != nil {
		_ = rawConn.Control(func(fd uintptr) {
			if v, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF); err == nil {
				actual = v
			}
		})
	}
	return actual
}
