package tsubasa

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxStreamMsg    = 0xFFFF
	streamBeat      = 5 * time.Second
	streamDeadBeats = 4
)

// StreamConn wraps a stream net.Conn with 2-byte big-endian length-delimited messages.
type StreamConn struct {
	c    net.Conn
	max  int
	rmu  sync.Mutex
	hdr  [2]byte
	wmu  sync.Mutex
	wbuf []byte
}

func NewStreamConn(c net.Conn, maxLen int) *StreamConn {
	if maxLen <= 0 || maxLen > maxStreamMsg {
		maxLen = maxStreamMsg
	}
	return &StreamConn{c: c, max: maxLen}
}

func (s *StreamConn) ReadMsg(buf []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if _, err := io.ReadFull(s.c, s.hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(s.hdr[:]))
	if n > s.max {
		return 0, fmt.Errorf("tsubasa: stream message %d exceeds max %d", n, s.max)
	}
	if n > len(buf) {
		if _, err := io.CopyN(io.Discard, s.c, int64(n)); err != nil {
			return 0, err
		}
		return 0, fmt.Errorf("tsubasa: buffer %d too small for message %d", len(buf), n)
	}
	if _, err := io.ReadFull(s.c, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *StreamConn) WriteMsg(p []byte) error {
	if len(p) > s.max {
		return fmt.Errorf("tsubasa: stream message %d exceeds max %d", len(p), s.max)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	need := 2 + len(p)
	if cap(s.wbuf) < need {
		s.wbuf = make([]byte, need)
	}
	b := s.wbuf[:need]
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	for len(b) > 0 {
		n, err := s.c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *StreamConn) SetReadDeadline(t time.Time) error  { return s.c.SetReadDeadline(t) }
func (s *StreamConn) SetWriteDeadline(t time.Time) error { return s.c.SetWriteDeadline(t) }
func (s *StreamConn) RemoteAddr() net.Addr               { return s.c.RemoteAddr() }
func (s *StreamConn) LocalAddr() net.Addr                { return s.c.LocalAddr() }
func (s *StreamConn) Close() error                       { return s.c.Close() }

type streamPulse struct {
	every  time.Duration
	lastRX atomic.Int64
	armed  atomic.Bool
	wg     sync.WaitGroup
}

func startStreamPulse(every time.Duration, done <-chan struct{}, l *Link, sc *StreamConn, kill func(silent time.Duration)) *streamPulse {
	mute := every < 0
	if every <= 0 {
		every = streamBeat
	}
	p := &streamPulse{every: every}
	p.lastRX.Store(time.Now().UnixNano())
	if !mute {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					if sc.WriteMsg(l.Keepalive()) != nil {
						return
					}
				}
			}
		}()
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(every / 2)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-t.C:
				if silent := now.Sub(time.Unix(0, p.lastRX.Load())); p.armed.Load() && silent > streamDeadBeats*every {
					kill(silent)
					return
				}
			}
		}
	}()
	return p
}

func (p *streamPulse) heard(evs []Event) {
	p.lastRX.Store(time.Now().UnixNano())
	for _, ev := range evs {
		if ev.Type == EventKeepalive {
			p.armed.Store(true)
		}
	}
}

func (p *streamPulse) heardAt() time.Time {
	return time.Unix(0, p.lastRX.Load())
}

func (p *streamPulse) wait() { p.wg.Wait() }
