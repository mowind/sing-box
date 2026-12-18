package rstream

import (
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

type Stream struct {
	c     *Conn
	id    uint64
	local bool

	mu   sync.Mutex
	cond *sync.Cond

	addr     string
	accepted bool

	sendQ       byteQueue
	sendBase    uint64
	sendNext    uint64
	writeClosed bool
	finSent     bool
	finAcked    bool
	retx        rangeSet
	retxTries   map[uint64]uint8
	acked       rangeSet
	peerMax     uint64
	openSent    bool
	openAcked   bool

	readQ       byteQueue
	readClosed  bool
	consumed    uint64
	recvNext    uint64
	recvHigh    uint64
	recvMax     uint64
	segs        []segment
	segHead     int
	wakePending bool
	finRecv     bool
	recvFinOff  uint64

	resetSent, resetRecv, resetAcked bool
	wantReset                        bool
	resetCode                        byte
	err                              error
	readDeadline                     time.Time
	deadlineTimer                    *time.Timer

	dgIn [][]byte
}

func newStream(c *Conn, id uint64, addr string, local bool) *Stream {
	s := &Stream{
		c:       c,
		id:      id,
		addr:    addr,
		local:   local,
		peerMax: c.cfg.StreamWindow,
		recvMax: c.cfg.StreamWindow,
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *Stream) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

func (s *Stream) ID() uint64 { return s.id }

func (s *Stream) Write(p []byte) (int, error) {
	n := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(p) > 0 {
		for s.err == nil && !s.writeClosed && s.sendQ.len() >= s.c.cfg.SendBuffer {
			s.cond.Wait()
		}
		if s.err != nil {
			return n, s.err
		}
		if s.writeClosed {
			return n, net.ErrClosed
		}
		take := s.c.cfg.SendBuffer - s.sendQ.len()
		if take > len(p) {
			take = len(p)
		}
		s.sendQ.push(p[:take])
		p = p[take:]
		n += take
		s.c.signal()
	}
	return n, nil
}

func (s *Stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.readQ.len() > 0 {
			n := s.readQ.read(p)
			s.consumed += uint64(n)
			if s.recvMax-s.consumed < s.c.cfg.StreamWindow/2 {
				s.c.signal()
			}
			return n, nil
		}
		if s.finRecv && s.recvNext >= s.recvFinOff {
			return 0, io.EOF
		}
		if s.err != nil {
			return 0, s.err
		}
		if s.readClosed {
			return 0, net.ErrClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		s.cond.Wait()
	}
}

func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	s.writeClosed = true
	s.cond.Broadcast()
	s.mu.Unlock()
	s.c.signal()
	return nil
}

func (s *Stream) Close() error {
	s.mu.Lock()
	s.writeClosed = true
	s.readClosed = true
	s.consumed += uint64(s.readQ.len())
	s.readQ.reset()
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
		s.deadlineTimer = nil
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	s.c.signal()
	return nil
}

func (s *Stream) Reset(code byte) {
	s.mu.Lock()
	if !s.resetSent && !s.resetRecv {
		s.wantReset, s.resetCode = true, code
	}
	if s.err == nil {
		s.err = ErrReset
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	s.c.signal()
}

func (s *Stream) ResetReceived() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resetRecv
}

func (s *Stream) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
		s.deadlineTimer = nil
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readDeadline = t
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
		s.deadlineTimer = nil
	}
	if !t.IsZero() {
		s.deadlineTimer = time.AfterFunc(time.Until(t), func() {
			s.mu.Lock()
			s.cond.Broadcast()
			s.mu.Unlock()
		})
	}
	return nil
}

func (s *Stream) SetDeadline(t time.Time) error      { return s.SetReadDeadline(t) }
func (s *Stream) SetWriteDeadline(time.Time) error   { return nil }

type streamAddr string

func (a streamAddr) Network() string { return "tsubasa-stream" }
func (a streamAddr) String() string  { return string(a) }

func (s *Stream) LocalAddr() net.Addr  { return streamAddr("local") }
func (s *Stream) RemoteAddr() net.Addr { return streamAddr(s.Addr()) }

func (s *Stream) finQueued() bool { return s.writeClosed }
func (s *Stream) finOff() uint64  { return s.sendBase + uint64(s.sendQ.len()) }

func (s *Stream) hasSendable(connCredit bool) bool {
	if s.resetSent || s.resetRecv {
		return false
	}
	if s.local && !s.openSent {
		return true
	}
	if !s.retx.empty() {
		return true
	}
	if s.sendNext < s.finOff() && s.sendNext < s.peerMax && connCredit {
		return true
	}
	return s.writeClosed && !s.finSent && s.sendNext == s.finOff()
}

func (s *Stream) has(off, n uint64) bool { return off >= s.sendBase && off+n <= s.finOff() }

func (s *Stream) appendBytes(b []byte, off, n uint64) []byte {
	return s.sendQ.appendAt(b, int(off-s.sendBase), int(n))
}

func (s *Stream) releaseAcked() {
	end := s.acked.prefixEnd(s.sendBase)
	if end <= s.sendBase {
		return
	}
	if m := s.finOff(); end > m {
		end = m
	}
	s.sendQ.discard(int(end - s.sendBase))
	s.sendBase = end
	s.acked.trimBelow(end)
	s.retx.trimBelow(end)
	for off := range s.retxTries {
		if off < end {
			delete(s.retxTries, off)
		}
	}
	s.cond.Broadcast()
}

func (s *Stream) consumedTotal() uint64 { return s.consumed }

type segment struct {
	off uint64
	b   []byte
}

func (s *Stream) keepSegment(off uint64, data []byte) {
	live := s.segs[s.segHead:]
	i := sort.Search(len(live), func(i int) bool { return live[i].off >= off })
	if i < len(live) && live[i].off == off {
		if len(live[i].b) < len(data) {
			live[i].b = copySegData(data)
		}
		return
	}
	if s.segHead > 0 && len(s.segs) == cap(s.segs) {
		n := copy(s.segs, live)
		clear(s.segs[n:])
		s.segs = s.segs[:n]
		s.segHead = 0
	}
	idx := s.segHead + i
	s.segs = append(s.segs, segment{})
	copy(s.segs[idx+1:], s.segs[idx:])
	s.segs[idx] = segment{off, copySegData(data)}
}

func copySegData(data []byte) []byte {
	if cap(data)-len(data) <= 256 {
		return data
	}
	return append([]byte(nil), data...)
}

func (s *Stream) deliverLocked(b []byte) {
	if s.readClosed {
		s.consumed += uint64(len(b))
	} else {
		s.readQ.push(b)
	}
	s.recvNext += uint64(len(b))
}

func (s *Stream) finished() bool {
	if s.resetRecv || (s.resetSent && s.resetAcked) {
		return true
	}
	sendDone := s.writeClosed && s.finAcked && s.sendQ.len() == 0
	recvDone := s.finRecv && s.recvNext >= s.recvFinOff && (s.readClosed || s.readQ.len() == 0)
	return sendDone && recvDone
}
