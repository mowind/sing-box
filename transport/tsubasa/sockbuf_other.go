//go:build !linux

package tsubasa

import "github.com/sagernet/sing/common"

func setUDPSocketBuffers(conn any) int {
	s, ok := common.Cast[udpSocketBufferSetter](conn)
	if !ok {
		return 0
	}
	actual := growSocketBuffer(s.SetReadBuffer)
	growSocketBuffer(s.SetWriteBuffer)
	return actual
}
