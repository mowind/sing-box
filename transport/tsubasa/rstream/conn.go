package rstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	Client       bool
	Send         func(p []byte) error
	SendBatch    func(pkts [][]byte) error
	MaxPacket    func() int
	StreamWindow uint64
	ConnWindow   uint64
	SendBuffer   int
	MaxAckDelay  time.Duration
	MaxStreams   int
	InitialRTT   time.Duration
	Resume       *Resume
	TailRepair   bool
	IdleTimeout  time.Duration
	Keepalive    time.Duration
	Logf         func(string, ...any)
}

func (c *Config) defaults() {
	if c.StreamWindow == 0 {
		c.StreamWindow = 8 << 20
	}
	if c.ConnWindow == 0 {
		c.ConnWindow = 32 << 20
	}
	if c.SendBuffer == 0 {
		c.SendBuffer = 8 << 20
	}
	if c.MaxAckDelay == 0 {
		c.MaxAckDelay = 5 * time.Millisecond
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 1024
	}
	if c.InitialRTT == 0 {
		c.InitialRTT = 300 * time.Millisecond
	}
	if c.MaxPacket == nil {
		c.MaxPacket = func() int { return 1200 }
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

var (
	ErrClosed = errors.New("rstream: connection closed")
	ErrReset  = errors.New("rstream: reset")
)

const (
	ackEvery       = 8
	maxAckRanges   = 64
	maxRecvRanges  = 128
	packetThresh   = 3
	inQueue        = 8192
	maxPTOProbes   = 2
	resetStopped   = 4
	maxShortBurst  = 256 << 10
	maxBatch       = 64
	pacingQuantum  = time.Millisecond
	minPacketBytes = 256
	noPacketPoll   = 20 * time.Millisecond
	maxCopies      = 3
	copyShare      = 8
	copyCreditMax  = 64 << 10
)

type Conn struct {
	cfg Config

	in     chan []byte
	wake   chan struct{}
	done   chan struct{}
	loopWg sync.WaitGroup
	closeO sync.Once
	accept chan *Stream

	mu      sync.Mutex
	streams map[uint64]*Stream
	nextID  uint64
	closed  bool

	pn       uint64
	unacked  []*sentPacket
	inflight int

	largestAcked    uint64
	haveAcked       bool
	srtt, rttvar    time.Duration
	latestRTT       time.Duration
	minRTT          time.Duration
	lossTime        time.Time
	ptoCount        int
	lastEliciting   time.Time
	probesDue       int
	delivered       uint64
	deliveredAt     time.Time
	firstSentAt     time.Time
	appLimitedUntil uint64
	cc              *bbr
	nextSend        time.Time

	recvd        rangeSet
	largestRecv  uint64
	largestAt    time.Time
	elicitedNoAk int
	gapAckAt     uint64
	ackThresh    int
	ackDelay     time.Duration
	peerAfSeq    uint64
	afSeq        uint64
	afThresh     int
	afDelay      time.Duration
	ackDue       time.Time
	ackNow       bool

	connPeerMax  uint64
	connSent     uint64
	connRecvMax  uint64
	connRecvd    uint64
	connConsumed uint64
	ctrl         []ctrlFrame

	lastRecv     time.Time
	lastSendAt   time.Time
	pingDue      bool
	pingReq      chan struct{}
	dumpReq      chan chan string
	sentBytes    uint64
	sentPackets  uint64
	lostBytes    uint64
	trace        [24]string
	traceN       int
	outq         [][]byte
	sendErrAt    time.Time
	sendErrCount int

	tail           tailSender
	cr             careful
	reo            reorder
	spurious       uint64
	copiesSent     uint64
	dgOut          []outDatagram
	dgSent         uint64
	dgDropped      uint64
	dgRecv         uint64
	dgOverrun      uint64
	laterCopies    []laterCopy
	copyCredit     int
	lossPermille   atomic.Uint32
	newData        bool
	backlog        uint64
	burstLeft      int
	burstRate      float64
	tailSets       []*tailSet
	recvRing       [recvRing]sentRecord
	tailRebuilt    uint64
	rebuiltReports []rebuiltReport
	lostCount      uint64
	ptoTotal       uint64

	snap             Stats
	connConsumedBase uint64
	closedPeer       map[uint64]time.Time

	wakeList      []*Stream
	streamScratch []*Stream
	lastReap      time.Time
	reapDue       bool
	lastPublish   time.Time
}

type ctrlFrame struct {
	typ  byte
	id   uint64
	max  uint64
	off  uint64
	code byte
}

type sentPacket struct {
	pn          uint64
	at          time.Time
	size        int
	frames      []sentFrame
	delivered   uint64
	deliveredAt time.Time
	firstSentAt time.Time
	appLimited  bool
	phase       uint8
	gapSeen     bool
	rebuilt     bool
	copied      bool
	lastCopyAt  time.Time
	repairedAt  time.Time
}

type sentFrame struct {
	typ      byte
	id       uint64
	off, len uint64
	fin      bool
	max      uint64
	code     byte
	tries    uint8
}

func New(cfg Config) *Conn {
	c := newConn(cfg)
	c.loopWg.Add(1)
	go func() {
		defer c.loopWg.Done()
		c.run()
	}()
	return c
}

func newConn(cfg Config) *Conn {
	cfg.defaults()
	c := &Conn{
		cfg:         cfg,
		in:          make(chan []byte, inQueue),
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
		accept:      make(chan *Stream, 64),
		streams:     make(map[uint64]*Stream),
		connPeerMax: cfg.ConnWindow,
		connRecvMax: cfg.ConnWindow,
		closedPeer:  make(map[uint64]time.Time),
		pingReq:     make(chan struct{}, 1),
		dumpReq:     make(chan chan string),
		lastRecv:    time.Now(),
	}
	if cfg.Client {
		c.nextID = 1
	} else {
		c.nextID = 2
	}
	mss := cfg.MaxPacket()
	if mss < 1200 {
		mss = 1200
	}
	c.cc = newBBR(mss)
	c.tail.init(mss)
	c.ackThresh, c.ackDelay = ackEvery, cfg.MaxAckDelay
	c.crStart(cfg.Resume)
	return c
}

func (c *Conn) Receive(p []byte) {
	select {
	case c.in <- p:
	default:
	}
}

func (c *Conn) Close() {
	c.closeO.Do(func() {
		c.mu.Lock()
		c.closed = true
		ss := make([]*Stream, 0, len(c.streams))
		for _, s := range c.streams {
			ss = append(ss, s)
		}
		c.mu.Unlock()
		close(c.done)
		for _, s := range ss {
			s.fail(ErrClosed)
		}
	})
}

// Wait blocks until the connection's background goroutine exits.
func (c *Conn) Wait() {
	c.loopWg.Wait()
}

func (c *Conn) Ping() {
	select {
	case c.pingReq <- struct{}{}:
	default:
	}
}

func (c *Conn) Dump() string {
	r := make(chan string, 1)
	select {
	case c.dumpReq <- r:
		return <-r
	case <-c.done:
		return "closed"
	case <-time.After(time.Second):
		return "rstream: connection loop did not answer"
	}
}

func (c *Conn) note(format string, a ...any) {
	c.trace[c.traceN%len(c.trace)] = time.Now().Format("15:04:05.000000 ") + fmt.Sprintf(format, a...)
	c.traceN++
}

func (c *Conn) dump(now time.Time) string {
	var b strings.Builder
	for i := c.traceN - len(c.trace); i < c.traceN; i++ {
		if i >= 0 {
			fmt.Fprintf(&b, "  | %s\n", c.trace[i%len(c.trace)])
		}
	}
	fmt.Fprintf(&b, "bbr round %d filled %v app-limited until %d (delivered %d)\n", c.cc.round, c.cc.filled, c.appLimitedUntil, c.delivered)
	fmt.Fprintf(&b, "pn %d inflight %d cwnd %d unacked %d srtt %v minrtt %v pto#%d probes %d ping %v bbr %d bw %.0f nextSend %v lastRecv %v ago lossTime %v ackDue %v ctrl %d conn sent %d/%d recv %d/%d",
		c.pn, c.inflight, c.cc.cwnd(), len(c.unacked), c.srtt, c.minRTT, c.ptoCount, c.probesDue, c.pingDue, c.cc.mode, c.cc.bw.get(),
		c.nextSend.Sub(now), now.Sub(c.lastRecv), !c.lossTime.IsZero(), !c.ackDue.IsZero(), len(c.ctrl), c.connSent, c.connPeerMax, c.connRecvd, c.connRecvMax)
	c.mu.Lock()
	for id, s := range c.streams {
		s.mu.Lock()
		fmt.Fprintf(&b, "\n  stream %d local %v open %v/%v send base %d next %d buf %d fin %v/%v/%v retx %v peerMax %d | recv next %d high %d max %d fin %v segs %d readBuf %d err %v",
			id, s.local, s.openSent, s.openAcked, s.sendBase, s.sendNext, s.sendQ.len(), s.writeClosed, s.finSent, s.finAcked, s.retx.r, s.peerMax,
			s.recvNext, s.recvHigh, s.recvMax, s.finRecv, len(s.segs), s.readQ.len(), s.err)
		s.mu.Unlock()
	}
	c.mu.Unlock()
	return b.String()
}

func (c *Conn) Done() <-chan struct{} { return c.done }

func (c *Conn) StreamsOpen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.streams)
}

func (c *Conn) Open(addr string) (*Stream, error) {
	if len(addr) > 255 {
		return nil, errors.New("rstream: address too long")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	s := newStream(c, c.nextID, addr, true)
	c.nextID += 2
	c.streams[s.id] = s
	c.mu.Unlock()
	c.signal()
	return s, nil
}

func (c *Conn) Accept(ctx context.Context) (*Stream, error) {
	select {
	case s := <-c.accept:
		return s, nil
	case <-c.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type Stats struct {
	SRTT, MinRTT       time.Duration
	Bandwidth          float64
	Cwnd               int
	Inflight           int
	Streams            int
	TailRepairs        uint64
	TailRebuilt        uint64
	TailRounds         uint64
	TailEarly          uint64
	Lost, PTOs         uint64
	Spurious           uint64
	Copies             uint64
	DatagramsSent      uint64
	DatagramsDropped   uint64
	DatagramsRecv      uint64
	DatagramsOverrun   uint64
	Filled             bool
	Loss               float64
	SentBytes          uint64
	SentPackets        uint64
	LostBytes          uint64
	DeliveredBytes     uint64
	Mode               string
	PacingRate         float64
	LossFactor         float64
	LossBelow, LossAt  float64
	Overdriven         bool
	PacketLoss         float64
	Resume             string
}

func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snap
}

func (c *Conn) publish() {
	st := Stats{
		SRTT: c.srtt, MinRTT: c.minRTT, Bandwidth: c.cc.bw.get(), Cwnd: c.cc.cwnd(), Inflight: c.inflight,
		TailRepairs: c.tail.repairs, TailRebuilt: c.tailRebuilt, TailRounds: c.tail.rounds, TailEarly: c.tail.early,
		Lost: c.lostCount, PTOs: c.ptoTotal,
		Filled: c.cc.filled, Loss: -1, Resume: c.cr.outcome, Spurious: c.spurious, Copies: c.copiesSent,
		DatagramsRecv: c.dgRecv, DatagramsOverrun: c.dgOverrun,
		SentBytes: c.sentBytes, SentPackets: c.sentPackets, LostBytes: c.lostBytes, DeliveredBytes: c.delivered,
		Mode: c.cc.mode.String(), PacingRate: c.cc.pacingRate(c.srtt), LossFactor: c.cc.lossFactor(),
		LossBelow: c.cc.lossDown, LossAt: c.cc.lossUp, Overdriven: c.cc.congested,
		PacketLoss: c.tail.lossEWMA,
	}
	if c.cc.fateRuns > 0 {
		st.Loss = c.cc.lossDown
	}
	c.lossPermille.Store(uint32(c.tail.lossEWMA * 1000))
	c.mu.Lock()
	st.Streams = len(c.streams)
	st.DatagramsSent, st.DatagramsDropped = c.dgSent, c.dgDropped
	c.snap = st
	c.mu.Unlock()
}

func (c *Conn) PacketLoss() float64 { return float64(c.lossPermille.Load()) / 1000 }

func (c *Conn) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Conn) flushWakes() {
	for i, s := range c.wakeList {
		s.mu.Lock()
		s.wakePending = false
		s.cond.Broadcast()
		s.mu.Unlock()
		c.wakeList[i] = nil
	}
	c.wakeList = c.wakeList[:0]
}

func (c *Conn) run() {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	for {
		select {
		case p := <-c.in:
			now := time.Now()
			c.onPacket(p, now)
			for i := 0; i < 64; i++ {
				select {
				case p := <-c.in:
					c.onPacket(p, now)
					continue
				default:
				}
				break
			}
			c.flushWakes()
		case <-c.wake:
		case <-c.pingReq:
			c.pingDue = true
		case r := <-c.dumpReq:
			r <- c.dump(time.Now())
		case <-t.C:
		case <-c.done:
			c.flushWakes()
			c.publish()
			return
		}
		now := time.Now()
		c.onTimers(now)
		c.flushWakes()
		c.sendAll(now)
		if c.reapDue || now.Sub(c.lastReap) >= 50*time.Millisecond {
			c.reap()
			c.reapDue = false
			c.lastReap = now
		}
		if c.lastPublish.IsZero() || now.Sub(c.lastPublish) >= 50*time.Millisecond {
			c.publish()
			c.lastPublish = now
		}
		t.Reset(c.nextDeadline(time.Now()))
	}
}

func (c *Conn) onPacket(p []byte, now time.Time) {
	var framesBuf [4]frame
	pn, frames, err := parsePacketInto(p, framesBuf[:0])
	if err != nil {
		return
	}
	c.lastRecv = now
	dup := c.recvd.contains(pn)
	if !dup {
		c.recvRing[pn%recvRing] = sentRecord{pn: pn, b: p}
	}
	c.recvd.add(pn, pn+1)
	c.recvd.keepNewest(maxRecvRanges)
	if !dup && len(c.tailSets) > 0 {
		defer c.tailOnData(pn, now)
	}
	eliciting := false
	for _, f := range frames {
		if f.typ != fAck && f.typ != fRepair && f.typ != fRebuilt {
			eliciting = true
		}
	}
	if pn > c.largestRecv || c.largestAt.IsZero() {
		if !c.largestAt.IsZero() && pn != c.largestRecv+1 {
			c.ackNow = true
			if m := c.largestRecv + 1; pn < m+packetThresh {
				c.gapAckAt = m + packetThresh
			}
		} else if c.gapAckAt != 0 && pn >= c.gapAckAt {
			c.ackNow = true
			c.gapAckAt = 0
		}
		c.largestRecv, c.largestAt = pn, now
	} else if eliciting {
		c.ackNow = true
	}
	if eliciting {
		c.elicitedNoAk++
		if c.elicitedNoAk >= c.ackThresh {
			c.ackNow = true
		} else if c.ackDue.IsZero() {
			c.ackDue = now.Add(c.ackDelay)
		}
	}
	if dup {
		return
	}
	for i := range frames {
		f := &frames[i]
		switch f.typ {
		case fAck:
			c.onAck(f, now)
		case fRepair:
			if c.elicitedNoAk > 0 {
				c.ackNow = true
			}
			c.tailOnRepair(f, now)
		case fRebuilt:
			c.onRebuilt(f.off, f.max)
		case fDatagram:
			if s := c.peerStream(f.id); s != nil {
				if s.pushDatagram(append([]byte(nil), f.data...)) {
					c.dgOverrun++
				}
				c.dgRecv++
			}
		case fAckFreq:
			if f.id > c.peerAfSeq {
				c.peerAfSeq = f.id
				c.ackThresh = int(min(max(f.max, 1), ackEvery))
				c.ackDelay = min(time.Duration(f.off)*time.Microsecond, c.cfg.MaxAckDelay)
			}
		case fStream:
			if s := c.peerStream(f.id); s != nil {
				c.onStreamData(s, f.off, f.data, f.fin)
			}
		case fOpen:
			if s := c.peerStream(f.id); s != nil {
				s.mu.Lock()
				announce := s.addr == "" && !s.accepted
				s.addr = f.addr
				s.accepted = s.accepted || announce
				s.mu.Unlock()
				if announce {
					select {
					case c.accept <- s:
					default:
						c.resetStream(s, 1)
					}
				}
			}
		case fMaxData:
			if f.id == 0 {
				if f.max > c.connPeerMax {
					c.connPeerMax = f.max
				}
			} else if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				if f.max > s.peerMax {
					s.peerMax = f.max
				}
				s.mu.Unlock()
			}
		case fReset:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.resetRecv = true
				s.mu.Unlock()
				c.reapDue = true
				s.fail(ErrReset)
			}
		}
	}
}

func (c *Conn) stream(id uint64) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

func (c *Conn) peerStream(id uint64) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.streams[id]; s != nil {
		return s
	}
	peerOdd := !c.cfg.Client
	if id == 0 || (id%2 == 1) != peerOdd || c.closed {
		return nil
	}
	if _, gone := c.closedPeer[id]; gone {
		return nil
	}
	n := 0
	for sid := range c.streams {
		if (sid%2 == 1) == peerOdd {
			n++
		}
	}
	if n >= c.cfg.MaxStreams {
		return nil
	}
	s := newStream(c, id, "", false)
	c.streams[id] = s
	return s
}

func (c *Conn) onStreamData(s *Stream, off uint64, data []byte, fin bool) {
	end := off + uint64(len(data))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetRecv || s.resetSent {
		return
	}
	if end > s.recvMax {
		s.mu.Unlock()
		c.resetStream(s, 2)
		s.mu.Lock()
		return
	}
	if s.readClosed && end > s.recvNext && len(data) > 0 {
		s.mu.Unlock()
		c.resetStream(s, resetStopped)
		s.mu.Lock()
		return
	}
	if fin {
		s.finRecv, s.recvFinOff = true, end
		c.reapDue = true
	}
	if end > s.recvHigh {
		c.connRecvd += end - s.recvHigh
		s.recvHigh = end
	}
	if end > s.recvNext && len(data) > 0 {
		if off > s.recvNext {
			s.keepSegment(off, data)
		} else {
			s.deliverLocked(data[s.recvNext-off:])
			for s.segHead < len(s.segs) && s.segs[s.segHead].off <= s.recvNext {
				sg := s.segs[s.segHead]
				s.segs[s.segHead] = segment{}
				s.segHead++
				if e := sg.off + uint64(len(sg.b)); e > s.recvNext {
					s.deliverLocked(sg.b[s.recvNext-sg.off:])
				}
			}
			if s.segHead == len(s.segs) {
				s.segs = s.segs[:0]
				s.segHead = 0
			} else if s.segHead >= 64 && s.segHead*2 >= len(s.segs) {
				n := copy(s.segs, s.segs[s.segHead:])
				clear(s.segs[n:])
				s.segs = s.segs[:n]
				s.segHead = 0
			}
		}
	}
	if !s.wakePending {
		s.wakePending = true
		c.wakeList = append(c.wakeList, s)
	}
}

func (c *Conn) onAck(f *frame, now time.Time) {
	if len(f.ranges) == 0 {
		return
	}
	largest := f.ranges[0].hi
	lowest := f.ranges[len(f.ranges)-1].lo
	if n := c.reo.acked(f.ranges, now); n > 0 {
		c.spurious += uint64(n)
	}
	var newestAcked *sentPacket
	ackedAny := false
	for i, p := range c.unacked {
		if p == nil || p.pn > largest {
			continue
		}
		if !inRanges(f.ranges, p.pn) {
			if p.pn >= lowest {
				p.gapSeen = true
			}
			continue
		}
		c.unacked[i] = nil
		ackedAny = true
		c.cc.fateOf(p.phase, p.size, false)
		c.crFate(p, false)
		if !p.copied {
			c.tailOnFate(p.gapSeen || p.rebuilt)
		}
		c.inflight -= p.size
		c.delivered += uint64(p.size)
		c.deliveredAt = now
		if newestAcked == nil || p.pn > newestAcked.pn {
			newestAcked = p
		}
		c.onFramesAcked(p)
	}
	if !ackedAny {
		return
	}
	if !c.haveAcked || largest > c.largestAcked {
		c.largestAcked, c.haveAcked = largest, true
	}
	var rs rateSample
	if newestAcked != nil {
		if newestAcked.pn == largest {
			sample := now.Sub(newestAcked.at)
			if sample <= 0 {
				sample = time.Microsecond
			}
			c.updateRTT(sample, time.Duration(f.ackDelay)*time.Microsecond)
			c.crRTT(sample)
			rs.rtt = c.latestRTT
		}
		c.firstSentAt = newestAcked.at
		interval := newestAcked.at.Sub(newestAcked.firstSentAt)
		if ack := now.Sub(newestAcked.deliveredAt); ack > interval {
			interval = ack
		}
		floor := c.minRTT
		if floor <= 0 {
			floor = time.Millisecond
		}
		if interval >= floor/2 && interval > 0 {
			rs.rate = float64(c.delivered-newestAcked.delivered) / interval.Seconds()
		}
		rs.priorDelivered = newestAcked.delivered
		rs.appLimited = newestAcked.appLimited
	}
	if c.appLimitedUntil > 0 && c.delivered > c.appLimitedUntil {
		c.appLimitedUntil = 0
	}
	c.ptoCount = 0
	c.detectLost(now)
	c.cc.onAck(now, c.delivered, rs, c.inflight)
	c.compact()
}

func inRanges(rs []ackRange, pn uint64) bool {
	for _, r := range rs {
		if pn >= r.lo && pn <= r.hi {
			return true
		}
	}
	return false
}

func (c *Conn) updateRTT(sample, ackDelay time.Duration) {
	if sample <= 0 {
		return
	}
	c.latestRTT = sample
	if c.minRTT == 0 || sample < c.minRTT {
		c.minRTT = sample
	}
	if ackDelay > c.cfg.MaxAckDelay {
		ackDelay = c.cfg.MaxAckDelay
	}
	adj := sample
	if sample-ackDelay >= c.minRTT {
		adj = sample - ackDelay
	}
	if c.srtt == 0 {
		c.srtt, c.rttvar = adj, adj/2
		return
	}
	d := c.srtt - adj
	if d < 0 {
		d = -d
	}
	c.rttvar = (3*c.rttvar + d) / 4
	c.srtt = (7*c.srtt + adj) / 8
}

func (c *Conn) onFramesAcked(p *sentPacket) {
	for _, f := range p.frames {
		switch f.typ {
		case fStream:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.acked.add(f.off, f.off+f.len)
				s.retx.remove(f.off, f.off+f.len)
				if f.fin {
					s.finAcked = true
					c.reapDue = true
				}
				s.releaseAcked()
				s.mu.Unlock()
			}
		case fOpen:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.openAcked = true
				s.mu.Unlock()
			}
		case fReset:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.resetAcked = true
				s.mu.Unlock()
				c.reapDue = true
			}
		}
	}
}

func (c *Conn) detectLost(now time.Time) {
	c.lossTime = time.Time{}
	if !c.haveAcked {
		return
	}
	rtt := c.latestRTT
	if c.srtt > rtt {
		rtt = c.srtt
	}
	delay := rtt*9/8 + c.reo.extra(c.minRTT)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	c.reo.decay(now, c.srtt)
	for i, p := range c.unacked {
		if p == nil {
			continue
		}
		if p.pn > c.largestAcked {
			break
		}
		ref, countOK := p.at, c.reo.countRule()
		if at := p.repairedAt; !at.IsZero() {
			ref, countOK = at.Add(rebuiltRepeat*c.copyGap()), false
		}
		if p.lastCopyAt.After(ref) {
			ref, countOK = p.lastCopyAt, false
		}
		if (countOK && c.largestAcked >= p.pn+packetThresh) || !ref.After(now.Add(-delay)) {
			c.unacked[i] = nil
			c.inflight -= p.size
			c.cc.fateOf(p.phase, p.size, true)
			c.crFate(p, true)
			if !p.copied {
				c.tailOnFate(true)
			}
			c.lostCount++
			c.lostBytes += uint64(p.size)
			c.reo.declared(p.pn, !p.repairedAt.IsZero())
			c.onLost(p)
			continue
		}
		if c.lossTime.IsZero() || ref.Add(delay).Before(c.lossTime) {
			c.lossTime = ref.Add(delay)
		}
		if ref == p.at {
			break
		}
	}
}

func (c *Conn) onLost(p *sentPacket) {
	for _, f := range p.frames {
		switch f.typ {
		case fStream:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				if !s.resetSent && !s.resetRecv {
					s.retx.add(f.off, f.off+f.len)
					if s.retxTries == nil {
						s.retxTries = make(map[uint64]uint8)
					}
					s.retxTries[f.off] = min(f.tries+1, maxCopies)
					s.retx.trimBelow(s.sendBase)
					for _, a := range s.acked.overlapping(f.off, f.off+f.len) {
						s.retx.remove(a.start, a.end)
					}
					if f.fin && !s.finAcked {
						s.finSent = false
					}
				}
				s.mu.Unlock()
			}
		case fOpen:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				if !s.openAcked {
					s.openSent = false
				}
				s.mu.Unlock()
			}
		case fMaxData, fReset:
			c.ctrl = append(c.ctrl, ctrlFrame{typ: f.typ, id: f.id, max: f.max, code: f.code})
		case fAckFreq:
			if f.id == c.afSeq {
				c.ctrl = append(c.ctrl, ctrlFrame{typ: f.typ, id: f.id, max: f.max, off: f.off})
			}
		}
	}
}

func (c *Conn) compact() {
	i := 0
	for i < len(c.unacked) && c.unacked[i] == nil {
		i++
	}
	if i > 0 {
		c.unacked = c.unacked[i:]
	}
	if len(c.unacked) > 256 && cap(c.unacked) > 4*len(c.unacked) {
		c.unacked = append([]*sentPacket(nil), c.unacked...)
	}
}

func (c *Conn) queueAckFrequency() {
	if c.srtt == 0 {
		return
	}
	every := ackEveryFor(c.cc.cwnd(), c.cfg.MaxPacket())
	delay := min(max(c.srtt/4, time.Millisecond), c.cfg.MaxAckDelay)
	if every == c.afThresh && delay > c.afDelay*3/4 && delay < c.afDelay*5/4 {
		return
	}
	c.afSeq++
	c.afThresh, c.afDelay = every, delay
	c.ctrl = append(c.ctrl, ctrlFrame{typ: fAckFreq, id: c.afSeq, max: uint64(every), off: uint64(delay / time.Microsecond)})
}

func ackEveryFor(cwnd, maxPacket int) int {
	if maxPacket <= 0 {
		return ackEvery
	}
	return min(max(cwnd/(4*maxPacket), 1), ackEvery)
}

func (c *Conn) ptoFrom() time.Time {
	if c.tail.sentAt.After(c.lastEliciting) {
		return c.tail.sentAt
	}
	return c.lastEliciting
}

func (c *Conn) pto() time.Duration {
	srtt, v := c.srtt, c.rttvar
	if srtt == 0 {
		srtt, v = c.cfg.InitialRTT, c.cfg.InitialRTT/2
	}
	if 4*v < time.Millisecond {
		v = time.Millisecond / 4
	}
	return (srtt + 4*v + c.cfg.MaxAckDelay) << c.ptoCount
}

func (c *Conn) onTimers(now time.Time) {
	if c.cfg.IdleTimeout > 0 && now.Sub(c.lastRecv) > c.cfg.IdleTimeout {
		c.cfg.Logf("rstream: nothing heard for %v: closing", c.cfg.IdleTimeout)
		c.Close()
		return
	}
	if c.keepsAlive() && !c.pingDue && now.Sub(c.lastSendAt) >= c.cfg.Keepalive {
		c.pingDue = true
	}
	if !c.lossTime.IsZero() && !now.Before(c.lossTime) {
		c.detectLost(now)
		c.compact()
	}
	if c.inflight > 0 && !c.lastEliciting.IsZero() && !now.Before(c.ptoFrom().Add(c.pto())) {
		c.ptoCount++
		c.ptoTotal++
		if c.ptoCount > 10 {
			c.ptoCount = 10
		}
		c.probesDue = maxPTOProbes
		c.lastEliciting = now
	}
	if !c.ackDue.IsZero() && !now.Before(c.ackDue) {
		c.ackNow = true
	}
	if mp := c.cfg.MaxPacket(); mp >= minPacketBytes {
		c.tailOnTimer(now, mp)
	}
}

func (c *Conn) nextDeadline(now time.Time) time.Duration {
	next := now.Add(time.Hour)
	consider := func(t time.Time) {
		if !t.IsZero() && t.Before(next) {
			next = t
		}
	}
	consider(c.ackDue)
	consider(c.lossTime)
	if c.cfg.IdleTimeout > 0 {
		consider(c.lastRecv.Add(c.cfg.IdleTimeout + time.Millisecond))
	}
	if c.keepsAlive() {
		consider(c.lastSendAt.Add(c.cfg.Keepalive))
	}
	consider(c.tail.due)
	if len(c.laterCopies) > 0 {
		consider(c.laterCopies[0].at)
	}
	if c.inflight > 0 && !c.lastEliciting.IsZero() {
		consider(c.ptoFrom().Add(c.pto()))
	}
	mp := c.cfg.MaxPacket()
	if c.wantSend() && c.inflight+mp <= c.cc.cwnd() {
		consider(c.nextSend.Add(-pacingQuantum))
	}
	d := next.Sub(now)
	if d < 0 {
		d = 0
	}
	if mp < minPacketBytes && d < noPacketPoll {
		d = noPacketPoll
	}
	return d
}

func (c *Conn) keepsAlive() bool {
	if c.cfg.Keepalive <= 0 || c.inflight != 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.streams) > 0
}

func (c *Conn) hasUnsent() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.dgOut) > 0 {
		return true
	}
	for _, s := range c.streams {
		s.mu.Lock()
		u := !s.resetSent && !s.resetRecv && (s.sendNext < s.finOff() || !s.retx.empty())
		s.mu.Unlock()
		if u {
			return true
		}
	}
	return false
}

func (c *Conn) wantSend() bool {
	if len(c.ctrl) > 0 || c.probesDue > 0 || c.pingDue {
		return true
	}
	c.mu.Lock()
	if len(c.dgOut) > 0 {
		c.mu.Unlock()
		return true
	}
	defer c.mu.Unlock()
	for _, s := range c.streams {
		s.mu.Lock()
		w := s.hasSendable(c.connPeerMax > c.connSent)
		s.mu.Unlock()
		if w {
			return true
		}
	}
	return false
}

func (c *Conn) sendAll(now time.Time) {
	c.sendCopies(now)
	c.queueWindowUpdates()
	defer func() {
		clear(c.streamScratch)
		c.streamScratch = c.streamScratch[:0]
	}()
	c.queueAckFrequency()
	defer c.flush(now)
	c.crCheck(now)
	if c.backlog == 0 && c.inflight > 0 {
		c.tailOnIdle(now)
	}
	if c.inflight == 0 && c.backlog > 0 && c.backlog <= maxShortBurst && c.burstLeft <= 0 {
		srtt := c.srtt
		if srtt == 0 {
			srtt = c.cfg.InitialRTT
		}
		c.burstLeft = int(c.backlog)
		c.burstRate = float64(c.backlog) / (srtt / 4).Seconds()
	}
	if bdp := c.cc.bdp(); (c.cc.bw.get() > 0 && uint64(c.inflight)+c.backlog < uint64(bdp)) ||
		(c.cc.bw.get() == 0 && c.backlog < uint64(c.cfg.MaxPacket()) && c.inflight < c.cc.cwnd()) {
		c.appLimitedUntil = max(c.appLimitedUntil, c.delivered+uint64(c.inflight)+c.backlog+1)
	}
	for i := 0; i < 1024; i++ {
		mp := c.cfg.MaxPacket()
		if mp < minPacketBytes {
			return
		}
		probe := c.probesDue > 0
		cwndOK := c.inflight+mp <= c.cc.cwnd()
		if !probe && !(cwndOK && c.nextSend.Sub(now) <= pacingQuantum) {
			if c.ackNow {
				c.sendPacket(now, mp, false)
			}
			if !c.wantSend() {
				c.tailOnIdle(now)
			}
			return
		}
		sent, eliciting := c.sendPacket(now, mp, true)
		if !sent {
			if cwndOK && !c.hasUnsent() {
				c.appLimitedUntil = c.delivered + uint64(c.inflight) + 1
				c.tailOnIdle(now)
			}
			return
		}
		if probe && eliciting {
			c.probesDue--
		}
		if !eliciting {
			return
		}
		now = time.Now()
	}
}

func (c *Conn) sendPacket(now time.Time, maxPacket int, withData bool) (bool, bool) {
	c.pn++
	pn := c.pn
	c.newData = false
	b := binary.AppendUvarint(make([]byte, 0, maxPacket), pn)
	hasAck, ackRides := false, !c.ackNow
	if c.ackNow || (!c.ackDue.IsZero() && withData) {
		if rs := c.ackRanges(maxPacket); len(rs) > 0 {
			for _, r := range c.rebuiltReports {
				b = appendRebuilt(b, r.first, r.bitmap)
			}
			b = appendAck(b, rs, uint64(now.Sub(c.largestAt)/time.Microsecond))
			hasAck = true
		}
	}
	var frames []sentFrame
	if withData {
		b, frames = c.fill(b, maxPacket, frames)
		if len(frames) == 0 && c.pingDue && c.probesDue == 0 {
			b = append(b, fPing)
			frames = append(frames, sentFrame{typ: fPing})
		}
		if len(frames) == 0 && c.probesDue > 0 {
			if b2, f2 := c.probeData(b, maxPacket); len(f2) > 0 {
				b, frames = b2, f2
			} else {
				b = append(b, fPing)
				frames = append(frames, sentFrame{typ: fPing})
			}
		}
	}
	if len(frames) == 0 && (!hasAck || ackRides) {
		c.pn--
		return false, false
	}
	if hasAck {
		c.ackNow, c.ackDue, c.elicitedNoAk = false, time.Time{}, 0
		c.rebuiltSent()
		if len(c.rebuiltReports) > 0 {
			c.ackDue = now.Add(c.copyGap())
		}
	}
	carriesData := false
	for _, f := range frames {
		if f.typ == fStream || f.typ == fDatagram {
			carriesData = true
			break
		}
	}
	c.emit(now, pn, b)
	copies := c.copiesFor(frames, len(b))
	for i := 1; i <= copies; i++ {
		lc := laterCopy{at: now.Add(time.Duration(i) * c.copyGap()), b: b}
		k := sort.Search(len(c.laterCopies), func(k int) bool { return c.laterCopies[k].at.After(lc.at) })
		c.laterCopies = slices.Insert(c.laterCopies, k, lc)
	}
	c.copiesSent += uint64(copies)
	if len(frames) == 0 {
		return true, false
	}
	c.pingDue = false
	c.lastSendAt = now
	if c.inflight == 0 {
		c.firstSentAt, c.deliveredAt = now, now
	}
	limited := c.appLimitedUntil > 0 || !carriesData || c.cc.mode == bbrProbeRTT
	p := &sentPacket{
		pn: pn, at: now, size: len(b), frames: frames, delivered: c.delivered,
		deliveredAt: c.deliveredAt, firstSentAt: c.firstSentAt, appLimited: limited,
		phase: c.crPhaseNow(limited), copied: copies > 0,
	}
	if copies > 0 {
		p.lastCopyAt = now.Add(time.Duration(copies) * c.copyGap())
	}
	if p.copied {
		p.phase = phaseUncounted
	}
	if p.phase == crPhase {
		c.cr.sent += float64(p.size)
	}
	if p.deliveredAt.IsZero() {
		p.deliveredAt = now
	}
	c.unacked = append(c.unacked, p)
	c.inflight += len(b)
	c.lastEliciting = now
	if carriesData {
		c.tailOnSent(p, b, c.newData, now)
	}
	srtt := c.srtt
	if srtt == 0 {
		srtt = c.cfg.InitialRTT
	}
	rate := c.cc.pacingRate(srtt)
	if c.burstLeft > 0 {
		rate = max(rate, c.burstRate)
		c.burstLeft -= len(b)
	}
	if rate > 0 {
		gap := time.Duration(float64(len(b)) / rate * float64(time.Second))
		if floor := now.Add(-2 * time.Millisecond); c.nextSend.Before(floor) {
			c.nextSend = floor
		}
		c.nextSend = c.nextSend.Add(gap)
	}
	return true, true
}

type laterCopy struct {
	at time.Time
	b  []byte
}

func (c *Conn) copyGap() time.Duration {
	srtt := c.srtt
	if srtt == 0 {
		srtt = c.cfg.InitialRTT
	}
	return min(max(srtt/16, 2*time.Millisecond), 20*time.Millisecond)
}

func (c *Conn) sendCopies(now time.Time) {
	n := 0
	for _, lc := range c.laterCopies {
		if lc.at.After(now) {
			break
		}
		c.emit(now, 0, lc.b)
		n++
	}
	if n > 0 {
		c.laterCopies = append(c.laterCopies[:0], c.laterCopies[n:]...)
	}
}

func (c *Conn) copiesFor(frames []sentFrame, size int) int {
	c.copyCredit = min(c.copyCredit+size/copyShare, copyCreditMax)
	want := packetCopies(frames)
	got := 0
	for got < want && c.copyCredit >= size {
		c.copyCredit -= size
		got++
	}
	if got == 0 && size <= 256 && c.tail.lossEWMA >= 0.03 {
		for _, f := range frames {
			if f.typ == fMaxData || f.typ == fOpen {
				return 1
			}
		}
	}
	return got
}

func packetCopies(frames []sentFrame) int {
	most := uint8(0)
	for _, f := range frames {
		if f.typ == fStream {
			most = max(most, f.tries)
		}
	}
	return max(int(most)-1, 0)
}

func (c *Conn) emit(now time.Time, pn uint64, b []byte) {
	c.sentBytes += uint64(len(b))
	c.sentPackets++
	if c.cfg.SendBatch != nil {
		c.outq = append(c.outq, b)
		if len(c.outq) >= maxBatch {
			c.flush(now)
		}
	} else if err := c.cfg.Send(b); err != nil {
		c.sendFailed(now, 1, err)
	}
}

func (c *Conn) flush(now time.Time) {
	if len(c.outq) == 0 {
		return
	}
	if err := c.cfg.SendBatch(c.outq); err != nil {
		c.sendFailed(now, len(c.outq), err)
	}
	clear(c.outq)
	c.outq = c.outq[:0]
}

func (c *Conn) sendFailed(now time.Time, n int, err error) {
	c.sendErrCount += n
	if now.Sub(c.sendErrAt) >= 10*time.Second {
		c.cfg.Logf("rstream: %d send(s) failed, latest: %v", c.sendErrCount, err)
		c.sendErrAt, c.sendErrCount = now, 0
	}
}

func (c *Conn) ackRanges(maxPacket int) []ackRange {
	limit := min(maxAckRanges, max(maxPacket/8, 16))
	rs := c.recvd.r
	out := make([]ackRange, 0, limit)
	for i := len(rs) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, ackRange{rs[i].start, rs[i].end - 1})
	}
	return out
}

func (c *Conn) queueWindowUpdates() {
	c.backlog = 0
	c.mu.Lock()
	ss := c.streamScratch[:0]
	for _, s := range c.streams {
		ss = append(ss, s)
	}
	c.streamScratch = ss
	c.mu.Unlock()
	var consumed uint64
	var resets []*Stream
	for _, s := range ss {
		s.mu.Lock()
		if s.wantReset && !s.resetSent {
			resets = append(resets, s)
		}
		consumed += s.consumedTotal()
		if !s.resetSent && !s.resetRecv {
			c.backlog += s.finOff() - s.sendNext + s.retx.size()
		}
		if !s.finRecv && !s.resetRecv && !s.resetSent && s.recvMax-s.consumedTotal() < c.cfg.StreamWindow/2 {
			s.recvMax = s.consumedTotal() + c.cfg.StreamWindow
			c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: s.id, max: s.recvMax})
		}
		s.mu.Unlock()
	}
	for _, s := range resets {
		s.mu.Lock()
		code := s.resetCode
		s.mu.Unlock()
		c.resetStream(s, code)
	}
	c.mu.Lock()
	for _, d := range c.dgOut {
		c.backlog += uint64(len(d.b))
	}
	c.mu.Unlock()
	c.connConsumed = c.connConsumedBase + consumed
	if c.connRecvMax-c.connConsumed < c.cfg.ConnWindow/2 {
		c.connRecvMax = c.connConsumed + c.cfg.ConnWindow
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: 0, max: c.connRecvMax})
	}
}

func (c *Conn) fill(b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	for len(c.ctrl) > 0 {
		f := c.ctrl[0]
		var nb []byte
		switch f.typ {
		case fMaxData:
			nb = appendMaxData(b, f.id, f.max)
		case fReset:
			nb = appendReset(b, f.id, f.code)
		case fAckFreq:
			nb = appendAckFreq(b, f.id, f.max, f.off)
		}
		if len(nb) > maxPacket {
			break
		}
		b = nb
		frames = append(frames, sentFrame{typ: f.typ, id: f.id, max: f.max, off: f.off, code: f.code})
		c.ctrl = c.ctrl[1:]
	}
	b, frames = c.fillDatagrams(b, maxPacket, frames)
	ss := c.streamScratch
	for pass := 0; pass < 2; pass++ {
		n := len(ss)
		for k := 0; k < n; k++ {
			s := ss[(int(c.pn)+k)%n]
			room := maxPacket - len(b) - streamFrameOverhead
			if room <= 0 {
				return b, frames
			}
			b, frames = c.fillStream(s, b, maxPacket, frames, pass == 0)
		}
	}
	return b, frames
}

func (c *Conn) fillStream(s *Stream, b []byte, maxPacket int, frames []sentFrame, retx bool) ([]byte, []sentFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetSent || s.resetRecv {
		return b, frames
	}
	if s.local && !s.openSent {
		if nb := appendOpen(b, s.id, s.addr); len(nb)+streamFrameOverhead < maxPacket {
			b = nb
			frames = append(frames, sentFrame{typ: fOpen, id: s.id})
			s.openSent = true
		} else {
			return b, frames
		}
	}
	for {
		room := maxPacket - len(b) - streamFrameOverhead
		if room <= 0 {
			return b, frames
		}
		var off, n uint64
		var tries uint8
		fin := false
		if retx {
			r, ok := s.retx.first()
			if !ok {
				if s.finQueued() && !s.finSent && s.sendNext == s.finOff() && s.acked.covers(s.sendBase, s.finOff()) {
					off, n, fin = s.finOff(), 0, true
				} else {
					return b, frames
				}
			} else {
				off, n = r.start, r.end-r.start
				tries = s.retxTries[off]
				delete(s.retxTries, off)
				if n > uint64(room) {
					n = uint64(room)
					if tries > 0 {
						s.retxTries[off+n] = tries
					}
				}
				s.retx.remove(off, off+n)
			}
		} else {
			end := s.finOff()
			limit := s.peerMax
			if cl := s.sendNext + (c.connPeerMax - c.connSent); c.connPeerMax > c.connSent && cl < limit {
				limit = cl
			} else if c.connPeerMax <= c.connSent {
				limit = s.sendNext
			}
			if end > limit {
				end = limit
			}
			if s.sendNext >= end {
				if s.finQueued() && !s.finSent && s.sendNext == s.finOff() {
					off, n, fin = s.sendNext, 0, true
				} else {
					return b, frames
				}
			} else {
				off, n = s.sendNext, end-s.sendNext
				if n > uint64(room) {
					n = uint64(room)
				}
				s.sendNext += n
				c.connSent += n
				c.newData = true
			}
		}
		if s.finQueued() && off+n == s.finOff() && !s.finAcked {
			fin = true
		}
		if !s.has(off, n) {
			continue
		}
		b = s.appendBytes(appendStreamHeader(b, s.id, off, n, fin), off, n)
		frames = append(frames, sentFrame{typ: fStream, id: s.id, off: off, len: n, fin: fin, tries: tries})
		if fin {
			s.finSent = true
		}
		if n == 0 {
			return b, frames
		}
	}
}

func (c *Conn) probeData(b []byte, maxPacket int) ([]byte, []sentFrame) {
	for _, p := range c.unacked {
		if p == nil {
			continue
		}
		var frames []sentFrame
		for _, f := range p.frames {
			if f.typ != fStream {
				continue
			}
			s := c.stream(f.id)
			if s == nil {
				continue
			}
			s.mu.Lock()
			ok := s.has(f.off, f.len) && !s.acked.covers(f.off, f.off+f.len)
			if !ok && f.fin && !s.finAcked {
				f.off, f.len, ok = f.off+f.len, 0, true
			}
			if ok && !s.resetSent && !s.resetRecv && len(b)+streamFrameOverhead+int(f.len) <= maxPacket {
				b = s.appendBytes(appendStreamHeader(b, f.id, f.off, f.len, f.fin), f.off, f.len)
				f.tries = min(f.tries+1, maxCopies)
				frames = append(frames, f)
			}
			s.mu.Unlock()
		}
		if len(frames) > 0 {
			return b, frames
		}
	}
	var frames []sentFrame
	var seenMax []uint64
	for i := len(c.unacked) - 1; i >= 0; i-- {
		p := c.unacked[i]
		if p == nil {
			continue
		}
		for _, f := range p.frames {
			switch f.typ {
			case fMaxData:
				if slices.Contains(seenMax, f.id) {
					continue
				}
				if f.id != 0 && c.stream(f.id) == nil {
					continue
				}
				nb := appendMaxData(b, f.id, f.max)
				if len(nb) > maxPacket {
					continue
				}
				b = nb
				seenMax = append(seenMax, f.id)
				frames = append(frames, sentFrame{typ: fMaxData, id: f.id, max: f.max})
			case fOpen:
				s := c.stream(f.id)
				if s == nil {
					continue
				}
				s.mu.Lock()
				openOK := !s.openAcked && !s.resetSent && !s.resetRecv
				addr := s.addr
				s.mu.Unlock()
				if !openOK {
					continue
				}
				nb := appendOpen(b, s.id, addr)
				if len(nb) > maxPacket {
					continue
				}
				b = nb
				frames = append(frames, sentFrame{typ: fOpen, id: s.id})
			case fReset:
				nb := appendReset(b, f.id, f.code)
				if len(nb) > maxPacket {
					continue
				}
				b = nb
				frames = append(frames, sentFrame{typ: fReset, id: f.id, code: f.code})
			}
		}
	}
	if len(frames) > 0 {
		return b, frames
	}
	return b, nil
}

func (c *Conn) resetStream(s *Stream, code byte) {
	s.mu.Lock()
	already := s.resetSent
	s.resetSent = true
	s.mu.Unlock()
	c.reapDue = true
	if !already {
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fReset, id: s.id, code: code})
	}
	s.fail(ErrReset)
}

func (c *Conn) reap() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, s := range c.streams {
		s.mu.Lock()
		done := s.finished()
		consumed := s.consumedTotal()
		s.mu.Unlock()
		if done {
			c.connConsumedBase += consumed
			delete(c.streams, id)
			if !s.local {
				c.closedPeer[id] = time.Now()
			}
		}
	}
	if len(c.closedPeer) > 1024 {
		cut := time.Now().Add(-time.Minute)
		for id, at := range c.closedPeer {
			if at.Before(cut) {
				delete(c.closedPeer, id)
			}
		}
	}
}
