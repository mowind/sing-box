//go:build linux

package tsubasa

import (
	"net"
	"sync"

	"github.com/sagernet/sing/common"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type udpBatchWriter struct {
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
	pool sync.Pool
}

func newUDPBatchWriter(conn net.PacketConn) *udpBatchWriter {
	c, ok := common.Cast[*net.UDPConn](conn)
	if !ok {
		return nil
	}
	w := &udpBatchWriter{
		pool: sync.Pool{
			New: func() any {
				s := make([]ipv4.Message, 0, 64)
				return &s
			},
		},
	}
	if la, _ := c.LocalAddr().(*net.UDPAddr); la != nil && la.IP.To4() != nil {
		w.v4 = ipv4.NewPacketConn(c)
	} else {
		w.v6 = ipv6.NewPacketConn(c)
	}
	return w
}

func (w *udpBatchWriter) writeBatch(pkts [][]byte, addr net.Addr) error {
	if len(pkts) == 0 {
		return nil
	}
	msgsPtr := w.pool.Get().(*[]ipv4.Message)
	msgs := (*msgsPtr)[:0]
	for _, p := range pkts {
		msgs = append(msgs, ipv4.Message{
			Buffers: [][]byte{p},
			Addr:    addr,
		})
	}
	ms := msgs
	var retErr error
	for len(ms) > 0 {
		var n int
		var err error
		if w.v4 != nil {
			n, err = w.v4.WriteBatch(ms, 0)
		} else {
			n, err = w.v6.WriteBatch(ms, 0)
		}
		if err != nil {
			retErr = err
			break
		}
		ms = ms[n:]
	}
	clear(msgs)
	*msgsPtr = msgs[:0]
	w.pool.Put(msgsPtr)
	return retErr
}
