//go:build !linux

package tsubasa

import "net"

type udpBatchWriter struct{}

func newUDPBatchWriter(net.PacketConn) *udpBatchWriter {
	return nil
}

func (*udpBatchWriter) writeBatch([][]byte, net.Addr) error {
	return nil
}
