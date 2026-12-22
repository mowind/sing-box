//go:build linux

package tsubasa

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/sagernet/sing/common"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const (
	batchReadCount   = 64
	batchReadBufSize = 4096

	gsoMaxSegments = 8
	gsoMaxBytes    = 65000
	gsoMinSize     = 1000
)

type udpBatchWriter struct {
	v4        *ipv4.PacketConn
	v6        *ipv6.PacketConn
	set       *PortSet          // a port range: one writer per socket
	per       []*udpBatchWriter // and they are these
	msgsPool  sync.Pool
	oobPool   sync.Pool
	noGSO     atomic.Bool
	refusedMu sync.Mutex
	refused   error
}

func newUDPBatchWriter(conn any) *udpBatchWriter {
	switch c := conn.(type) {
	case *net.UDPConn:
		return newUDPConnBatchWriter(c)
	case *PortSet:
		w := &udpBatchWriter{set: c}
		w.per = make([]*udpBatchWriter, len(c.socks))
		for i, sock := range c.socks {
			w.per[i] = newUDPConnBatchWriter(sock)
		}
		return w
	case *portSock:
		return newUDPBatchWriter(c.set)
	case *faketcpServerConn:
		return nil
	default:
		if c, ok := common.Cast[*net.UDPConn](conn); ok {
			return newUDPConnBatchWriter(c)
		}
		return nil
	}
}

func newUDPConnBatchWriter(c *net.UDPConn) *udpBatchWriter {
	w := &udpBatchWriter{
		msgsPool: sync.Pool{
			New: func() any {
				s := make([]ipv4.Message, 0, 64)
				return &s
			},
		},
		oobPool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, 64*unix.CmsgSpace(2))
				return &b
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

func planGSORuns(pkts [][]byte, segment bool) [][2]int {
	runs := make([][2]int, 0, len(pkts))
	for i := 0; i < len(pkts); {
		j := i + 1
		if segment && len(pkts[i]) >= gsoMinSize {
			size, total := len(pkts[i]), len(pkts[i])
			for j < len(pkts) && j-i < gsoMaxSegments &&
				len(pkts[j]) <= size && len(pkts[j]) >= gsoMinSize && total+len(pkts[j]) <= gsoMaxBytes {
				total += len(pkts[j])
				j++
				if len(pkts[j-1]) < size {
					break
				}
			}
		}
		runs = append(runs, [2]int{i, j})
		i = j
	}
	return runs
}

func (w *udpBatchWriter) writeBatch(pkts [][]byte, addr net.Addr, segment bool) error {
	if len(pkts) == 0 {
		return nil
	}
	if w.set != nil {
		if w.set.known.Load() == 0 {
			return w.per[0].writeBatch(pkts, addr, segment) // every flow is answered from the first socket
		}
		ua := asUDPAddr(addr)
		if ua == nil {
			return errors.New("tsubasa: batch address is not UDP")
		}
		return w.per[w.set.sockFor(ua)].writeBatch(pkts, addr, segment)
	}
	if !segment || w.noGSO.Load() {
		return w.send(pkts, addr, false)
	}
	err := w.send(pkts, addr, true)
	if err != nil && !w.noGSO.Load() && gsoRefused(err) {
		err2 := w.send(pkts, addr, false)
		if err2 == nil {
			w.noGSO.Store(true)
			w.refusedMu.Lock()
			if w.refused == nil {
				w.refused = err
			}
			w.refusedMu.Unlock()
		}
		return err2
	}
	return err
}

func (w *udpBatchWriter) takeRefusal() error {
	if w.set != nil {
		var first error
		for _, sub := range w.per {
			if err := sub.takeRefusal(); err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	w.refusedMu.Lock()
	err := w.refused
	w.refused = nil
	w.refusedMu.Unlock()
	return err
}

func (w *udpBatchWriter) send(pkts [][]byte, addr net.Addr, gso bool) error {
	msgsPtr := w.msgsPool.Get().(*[]ipv4.Message)
	msgs := (*msgsPtr)[:0]
	oobPtr := w.oobPool.Get().(*[]byte)
	oob := (*oobPtr)[:0]

	space := unix.CmsgSpace(2)
	for i := 0; i < len(pkts); {
		j := i + 1
		if gso && len(pkts[i]) >= gsoMinSize {
			size, total := len(pkts[i]), len(pkts[i])
			for j < len(pkts) && j-i < gsoMaxSegments &&
				len(pkts[j]) <= size && len(pkts[j]) >= gsoMinSize && total+len(pkts[j]) <= gsoMaxBytes {
				total += len(pkts[j])
				j++
				if len(pkts[j-1]) < size {
					break
				}
			}
		}
		m := ipv4.Message{
			Buffers: pkts[i:j:j],
			Addr:    addr,
		}
		if j-i > 1 {
			start := len(oob)
			oob = append(oob, make([]byte, space)...)
			putSegmentSize(oob[start:], len(pkts[i]))
			m.OOB = oob[start : start+space : start+space]
		}
		msgs = append(msgs, m)
		i = j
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
	w.msgsPool.Put(msgsPtr)
	*oobPtr = oob[:0]
	w.oobPool.Put(oobPtr)
	return retErr
}

func putSegmentSize(c []byte, size int) {
	h := (*unix.Cmsghdr)(unsafe.Pointer(&c[0]))
	h.Level = unix.SOL_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(c[unix.CmsgLen(0):], uint16(size))
}

func gsoRefused(err error) bool {
	return errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMSGSIZE)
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
