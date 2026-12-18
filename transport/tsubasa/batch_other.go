//go:build !linux

package tsubasa

import "net"

type udpBatchWriter struct{}

func newUDPBatchWriter(any) *udpBatchWriter {
	return nil
}

func (*udpBatchWriter) writeBatch([][]byte, net.Addr, bool) error {
	return nil
}

func (*udpBatchWriter) takeRefusal() error {
	return nil
}

type udpBatchReader struct{}

func newUDPBatchReader(any) *udpBatchReader {
	return nil
}

func (*udpBatchReader) readBatch() (int, error) {
	return 0, nil
}

func (*udpBatchReader) packet(int) []byte {
	return nil
}

func (*udpBatchReader) addr(int) net.Addr {
	return nil
}
