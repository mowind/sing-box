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
	maxStreamMsg = 0xFFFF
	streamBeat   = 5 * time.Second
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

// streamPulse is one stream session's voice, and its judgement of the other
// end. It sends what is owed and has found nothing to ride -- the reports
// the other end wants, the answer to what it asked or told -- and what the
// link asks (Link.PathProbes): after a report owed is late, and again while
// unanswered. A client that has sent nothing for a drawn beat asks whether
// the stream is there. A server answers its client's question with one of
// its own -- what it learns how late answers come by, sending little of its
// own -- and asks once its client has said nothing for longer than a beat,
// and when the hub doubts it. When what was asked goes unanswered
// (Link.Silent) the session ends.
type streamPulse struct {
	l      *Link
	client bool
	lastRX atomic.Int64  // unix nanoseconds of the latest authenticated message
	say    chan struct{} // something to send now
	asked  atomic.Bool   // the client asked whether the stream is there
	doubts atomic.Bool   // the hub asks whether it is there (doubt)
	wg     sync.WaitGroup
}

// startStreamPulse runs the pulse until done closes; kill ends the session
// (it must unblock a writer stuck on the dead stream). beat == 0 selects
// streamBeat; client: this end keeps the path.
func startStreamPulse(beat time.Duration, client bool, done <-chan struct{}, l *Link, sc *StreamConn, kill func()) *streamPulse {
	if beat <= 0 {
		beat = streamBeat
	}
	p := &streamPulse{l: l, client: client, say: make(chan struct{}, 1)}
	began := time.Now()
	p.lastRX.Store(began.UnixNano())
	out := make(chan [][]byte, 16)
	p.wg.Add(2)
	go func() { // may block in a write to a dead stream; kill closes it
		defer p.wg.Done()
		for {
			select {
			case <-done:
				return
			case ws := <-out:
				for _, w := range ws {
					if sc.WriteMsg(w) != nil {
						return
					}
				}
			}
		}
	}()
	go func() { // never blocks, so a stuck writer cannot hide the silence
		defer p.wg.Done()
		keep := jittered(beat) // a drawn beat, not a fixed one
		promise := time.Duration(float64(beat) * (1 + jitterSpread))
		t := time.NewTimer(pathTick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-p.say:
			case <-t.C:
			}
			now := time.Now()
			sent := l.SentAt()
			if sent.IsZero() {
				sent = began
			}
			ws := append(l.Tell(), l.PathProbes()...)
			if !l.Asking() {
				heard := now.Sub(p.heardAt())
				switch {
				case client && now.Sub(sent) >= keep:
					keep = jittered(beat)
					ws = append(ws, l.Ask()...)
				case p.asked.Swap(false):
					ws = append(ws, l.Ask()...)
				case !client && heard >= promise+l.AnswerTime():
					ws = append(ws, l.Ask()...)
				case p.doubts.Swap(false) && heard >= l.AnswerTime():
					ws = append(ws, l.Ask()...)
				}
			}
			if len(ws) > 0 {
				select {
				case out <- ws:
				default: // the writer is stuck: what it was to ask goes unanswered all the same
				}
			}
			if l.Silent() {
				kill()
				return
			}
			next := pathAckInterval
			switch {
			case l.Asking() || l.Due():
				next = pathTick
			case client:
				next = min(next, max(keep-now.Sub(sent), pathTick))
			}
			t.Reset(next)
		}
	}()
	return p
}

// heardAt is when the peer was last heard from.
func (p *streamPulse) heardAt() time.Time { return time.Unix(0, p.lastRX.Load()) }

// gone and doubt make the session a holder of its inner addresses
// (tunHub.reclaim).
func (p *streamPulse) gone() bool { return p.l.Silent() }

func (p *streamPulse) doubt() {
	p.doubts.Store(true)
	p.tell()
}

// heard notes a message that decoded, and has what it asks for answered. Not
// by the caller, which reads the stream: two ends that each wait on a write
// before they read again wait for ever once both streams are full.
func (p *streamPulse) heard(evs []Event) {
	p.lastRX.Store(time.Now().UnixNano())
	for _, ev := range evs {
		switch ev.Type {
		case EventKeepalive:
			if !p.client {
				p.asked.Store(true)
			}
		case EventAnswer:
			p.tell()
		}
	}
}

// tell has the pulse look at once at what the session has to say.
func (p *streamPulse) tell() {
	select {
	case p.say <- struct{}{}:
	default:
	}
}

// wait returns once the pulse's goroutines have stopped; call it after done has
// closed and the stream is closed.
func (p *streamPulse) wait() { p.wg.Wait() }
