//go:build linux

package tsubasa

import (
	"net"
	"sync"

	"github.com/sagernet/sing/common"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	batchReadCount   = 64
	batchReadBufSize = 4096
)

type udpBatchWriter struct {
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
	pool sync.Pool
}

func newUDPBatchWriter(conn any) *udpBatchWriter {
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

type udpBatchReader struct {
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
	msgs []ipv4.Message
}

func newUDPBatchReader(conn any) *udpBatchReader {
	c, ok := common.Cast[*net.UDPConn](conn)
	if !ok {
		return nil
	}
	msgs := make([]ipv4.Message, batchReadCount)
	backing := make([]byte, batchReadCount*batchReadBufSize)
	for i := range msgs {
		start := i * batchReadBufSize
		msgs[i].Buffers = [][]byte{backing[start : start+batchReadBufSize]}
	}
	r := &udpBatchReader{msgs: msgs}
	if la, _ := c.LocalAddr().(*net.UDPAddr); la != nil && la.IP.To4() != nil {
		r.v4 = ipv4.NewPacketConn(c)
	} else {
		r.v6 = ipv6.NewPacketConn(c)
	}
	return r
}

func (r *udpBatchReader) readBatch() (int, error) {
	if r.v4 != nil {
		return r.v4.ReadBatch(r.msgs, 0)
	}
	return r.v6.ReadBatch(r.msgs, 0)
}

func (r *udpBatchReader) packet(i int) []byte {
	return r.msgs[i].Buffers[0][:r.msgs[i].N]
}

func (r *udpBatchReader) addr(i int) net.Addr {
	return r.msgs[i].Addr
}
