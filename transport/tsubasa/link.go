package tsubasa

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
)

const (
	fecMTUReserve         = (FecRepairHdr - FecDataHdr) + fec.SymOverhead
	embedLossThresholdPPM = 3000

	harqKeepGens = 4096
	harqBurst    = 256
	harqSparePPM = 30000
	harqCopyGap  = 20 * time.Millisecond
	harqMinWait  = 60 * time.Millisecond
	nackScanMax  = 256
	nackPerFrame = 32
)

type repairItem struct {
	gen   uint32
	k, e  uint16
	seed  uint32
	coded []byte
}

type EventType int

const (
	EventNone EventType = iota
	EventData
	EventProbeReq
	EventProbe
	EventShapeCfg
	EventFecCfg
	EventStatus
	EventNack
	EventKeepalive
	EventReply
	EventStream
	EventPortsAsk
	EventPorts
)

type HopStatus struct {
	Hop    int
	MinRTT time.Duration
	Loss   float64
	BtlBw  float64
	Win    Window
}

type Event struct {
	Type       EventType
	Data       []byte
	Seq        uint32
	Ordered    bool
	Gen        uint32
	ProbeSize  int
	Specs      []ProbeSpec
	Win        Window
	MaxWire    int
	Redundancy int
	LossPPM    int
	Status     HopStatus
	Nacks      []NackEntry
	Reply      [][]byte
	Token      uint32
	InPlaceOf  []byte
	Ports      []uint16
	Carry      int
}

type pathState struct {
	est    *Estimator
	copa   *Copa
	high   uint64
	highAt time.Time
	pkts   uint64
	bytes  uint64
	owed   bool
	in     Tally
	dataAt time.Time
	born   time.Time
}

type HARQConfig struct {
	Deadline  time.Duration
	Settle    time.Duration
	Tries     int
	KeepBytes int
	Share     float64
}

type nackState struct {
	try  int
	sent int
	last time.Time
}

type Link struct {
	sess *Session
	re   *Reassembler

	decodeMu sync.Mutex
	rxBuf    []byte

	pmu          sync.RWMutex
	p            SizingParams
	baseMaxWire  int
	fecOn        bool
	obfsOverhead int

	mu             sync.Mutex
	nextMsgID      uint16
	enc            *fec.Encoder
	dec            *fec.Decoder
	maxGen         int
	redundancy     int
	pendingRepairs []repairItem
	sinceFlush     int
	perFlush       float64

	embedFEC  atomic.Bool
	egressPPM atomic.Int64
	rest      atomic.Bool
	wide      atomic.Bool

	harqOn     bool
	harq       HARQConfig
	peerHARQ   atomic.Bool
	answered   map[uint32]int
	harqTokens float64
	nacks      map[uint32]nackState
	nNacks     atomic.Uint64
	nAnswered  atomic.Uint64
	symbolsIn  atomic.Uint64

	paths  [MaxPaths]*pathState
	ps     pathSet
	acksOn atomic.Bool
	timed  atomic.Bool
	epoch  time.Time
	hsRTT  atomic.Int64
	rmu    sync.Mutex
	useGot atomic.Uint64
	useOf  atomic.Uint64

	nDelivered     atomic.Uint64
	nRecovered     atomic.Uint64
	nRebuilt       atomic.Uint64
	nGensSealed    atomic.Uint64
	nSourcesSealed atomic.Uint64
	nRepairsMade   atomic.Uint64

	sendSeq atomic.Uint32

	ccMu sync.Mutex
	ccOn atomic.Bool

	pq   *pqState
	diag *LossDiag
}

func NewLink(sess *Session, win Window, maxWire int, policy Policy) (*Link, error) {
	if sess == nil {
		return nil, errors.New("tsubasa: session is required")
	}
	p := SizingParams{
		Overhead: Overhead,
		DataHdr:  DataHdr,
		FragHdr:  FragHdr,
		MaxWire:  maxWire,
		Win:      win,
		Policy:   policy,
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	l := &Link{
		sess:        sess,
		p:           p,
		baseMaxWire: maxWire,
		re:          NewReassembler(0),
		epoch:       time.Now(),
	}
	for i := range l.paths {
		l.paths[i] = &pathState{est: NewAt(l.epoch), copa: NewCopa(0.5), born: l.epoch}
	}
	l.ps.init()
	if sess.Has(CapPQ) && !sess.Upgraded() {
		l.pq = &pqState{}
	}
	return l, nil
}

func (l *Link) EnableFEC(maxGen, redundancy int) {
	if maxGen < 1 {
		maxGen = 8
	} else if maxGen > fec.MaxGenK {
		maxGen = fec.MaxGenK
	}
	if redundancy < 0 {
		redundancy = 0
	} else if redundancy > maxGen {
		redundancy = maxGen
	}
	l.pmu.Lock()
	l.fecOn = true
	l.p.Overhead = Overhead + FecDataHdr
	l.p.MaxWire = l.baseMaxWire - fecMTUReserve
	l.pmu.Unlock()

	l.mu.Lock()
	l.enc = fec.NewEncoder()
	l.dec = fec.NewDecoder(0)
	l.maxGen = maxGen
	l.redundancy = redundancy
	l.mu.Unlock()

	l.decodeMu.Lock()
	if l.diag != nil {
		l.dec.SetGenHook(l.diag.Generation)
	}
	l.decodeMu.Unlock()
}

func (l *Link) SetDiag(d *LossDiag) {
	l.decodeMu.Lock()
	l.diag = d
	if l.dec != nil {
		if d != nil {
			l.dec.SetGenHook(d.Generation)
		} else {
			l.dec.SetGenHook(nil)
		}
	}
	l.decodeMu.Unlock()
}

func (l *Link) EnableHARQ(cfg HARQConfig) {
	if cfg.Deadline <= 0 {
		cfg.Deadline = 400 * time.Millisecond
	}
	if cfg.Settle <= 0 {
		cfg.Settle = 50 * time.Millisecond
	}
	if cfg.Tries <= 0 {
		cfg.Tries = 3
	}
	if cfg.KeepBytes <= 0 {
		cfg.KeepBytes = 8 << 20
	}
	if cfg.Share <= 0 {
		cfg.Share = 0.5
	}
	l.mu.Lock()
	if l.enc == nil {
		l.mu.Unlock()
		return
	}
	l.harqOn, l.harq = true, cfg
	l.enc.SetRetention(harqKeepGens, cfg.KeepBytes, 2*cfg.Deadline)
	l.answered = make(map[uint32]int)
	l.harqTokens = harqBurst
	dec := l.dec
	l.mu.Unlock()

	l.decodeMu.Lock()
	dec.SetRetention(harqKeepGens, cfg.Deadline)
	l.nacks = make(map[uint32]nackState)
	l.decodeMu.Unlock()
}

func (l *Link) EnableObfs(overhead int) {
	l.pmu.Lock()
	l.obfsOverhead = overhead
	l.p.Overhead += overhead
	l.pmu.Unlock()
}

func (l *Link) EnableCC(delta float64, compete bool) {
	l.ccMu.Lock()
	for _, p := range l.paths {
		if delta > 0 {
			p.copa.SetBaseDelta(delta)
		}
		p.copa.SetCompetitive(compete)
	}
	l.ccMu.Unlock()
	l.ccOn.Store(true)
}

func (l *Link) SetDelta(d float64) {
	l.ccMu.Lock()
	for _, p := range l.paths {
		p.copa.SetBaseDelta(d)
	}
	l.ccMu.Unlock()
}

func (l *Link) SetCompetitive(on bool) {
	l.ccMu.Lock()
	for _, p := range l.paths {
		p.copa.SetCompetitive(on)
	}
	l.ccMu.Unlock()
}

func (l *Link) PacingRate() float64 {
	var sum float64
	l.ccMu.Lock()
	defer l.ccMu.Unlock()
	for _, p := range l.activeStates() {
		if p.est.MinRTT() == 0 {
			return 0
		}
		sum += p.copa.PacingRate()
	}
	return sum
}

func (l *Link) BtlBw() float64 {
	return l.activeStates()[0].est.BtlBw()
}

func (l *Link) Delta() float64 {
	l.ccMu.Lock()
	defer l.ccMu.Unlock()
	return l.activeStates()[0].copa.Delta()
}

func (l *Link) ID() uint32 { return l.sess.ID() }

func (l *Link) Params() SizingParams {
	l.pmu.RLock()
	defer l.pmu.RUnlock()
	return l.p
}

func (l *Link) SetWindow(win Window, maxWire int) error {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	baseMaxWire := l.baseMaxWire
	if maxWire > 0 {
		baseMaxWire = maxWire
	}
	np := l.p
	np.Win = win
	np.MaxWire = baseMaxWire
	if l.fecOn {
		np.MaxWire -= fecMTUReserve
	}
	if err := np.Validate(); err != nil {
		return err
	}
	l.baseMaxWire = baseMaxWire
	l.p = np
	return nil
}

func (l *Link) SetRedundancy(n int) {
	l.mu.Lock()
	if n < 0 {
		n = 0
	} else if n > l.maxGen {
		n = l.maxGen
	}
	l.redundancy = n
	l.mu.Unlock()
}

func (l *Link) SetEgressLoss(ppm int) {
	l.embedFEC.Store(ppm > embedLossThresholdPPM)
	l.egressPPM.Store(int64(ppm))
}

// InheritFEC takes from old what old's peer last asked of it: the repairs to a
// generation, whether to rest, and the loss of its egress. It is for a session
// made in old's place, to the same peer over the same path, which would
// otherwise send with the least until its peer had counted enough of it to
// ask again: up to an adapt interval of a lossy path with one repair to a
// generation.
func (l *Link) InheritFEC(old *Link) {
	old.mu.Lock()
	r := old.redundancy
	old.mu.Unlock()
	l.SetRedundancy(r)
	l.SetEgressLoss(int(old.egressPPM.Load()))
	l.rest.Store(old.rest.Load())
	l.wide.Store(old.wide.Load())
}

func (l *Link) seal(pl []byte) []byte {
	return l.sealOn(l.ps.pick(), pl)
}

func (l *Link) sealOn(path uint8, pl []byte) []byte {
	wire := l.sess.SealPath(path, pl)
	if !l.timed.Load() {
		// No report has come of what this end sends, and none is expected:
		// a record of when each packet went would be kept for nobody, at a
		// clock read a packet. The first report to come begins it.
		return wire
	}
	now := time.Now()
	l.paths[path].est.OnSend(binary.BigEndian.Uint64(wire[4:12]), len(wire), now)
	if len(pl) > 0 && FrameType(pl[0]) != TypeAck {
		l.ps.noteSend(path, now)
	}
	return wire
}

func (l *Link) MinRTT() time.Duration {
	var m time.Duration
	for _, p := range l.activeStates() {
		if r := p.est.MinRTT(); r > 0 && (m == 0 || r < m) {
			m = r
		}
	}
	return m
}

func (l *Link) LastRTT() time.Duration {
	var m time.Duration
	for _, p := range l.activeStates() {
		if r := p.est.LastRTT(); r > 0 && (m == 0 || r < m) {
			m = r
		}
	}
	return m
}

func (l *Link) slowestRTT() time.Duration {
	var m time.Duration
	for _, p := range l.activeStates() {
		if r := p.est.MinRTT(); r > m {
			m = r
		}
	}
	return m
}

// Secured reports whether the session is under the keys of the post-quantum
// exchange: after that exchange, or from the start on a session of the hybrid
// handshake.
func (l *Link) Secured() bool { return l.sess.Upgraded() }

func (l *Link) EnableAcks() { l.acksOn.Store(true); l.timed.Store(true) }

func (l *Link) Received() bool {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	for _, p := range l.paths {
		if p.pkts > 0 {
			return true
		}
	}
	return false
}

func (l *Link) EncodeAcks() [][]byte {
	if !l.acksOn.Load() {
		return nil
	}
	now := time.Now()
	var acks []FrameAck
	l.rmu.Lock()
	for i, p := range l.paths {
		if !p.owed {
			continue
		}
		p.owed = false
		acks = append(acks, FrameAck{
			Path:    uint8(i),
			Ctr:     p.high,
			Packets: p.pkts,
			Bytes:   p.bytes,
			RecvAt:  uint64(p.highAt.Sub(l.epoch).Microseconds()),
			Hold:    uint32(min(now.Sub(p.highAt).Microseconds(), math.MaxUint32)),
		})
	}
	l.rmu.Unlock()
	out := make([][]byte, len(acks))
	for i, a := range acks {
		out[i] = l.sealOn(a.Path, BuildAckFrame(a, 0))
	}
	return out
}

func (l *Link) Encode(app []byte) ([][]byte, error) {
	if len(app) > 0xFFFF {
		return nil, fmt.Errorf("tsubasa: datagram %d B exceeds 65535", len(app))
	}
	if l.PQPending() {
		return nil, ErrNotReady
	}
	if l.ps.watched() {
		l.ps.lastData.Store(time.Now().UnixNano())
	}
	l.pmu.RLock()
	p := l.p
	fecOn := l.fecOn
	base := l.baseMaxWire
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()

	chunks, err := p.Plan(len(app))
	if err != nil {
		return nil, err
	}
	inners, err := l.buildInners(app, chunks)
	if err != nil {
		return nil, err
	}
	limit := 0 // the generation's size, when it is not the usual one
	if fecOn {
		l.mu.Lock()
		l.sinceFlush += len(inners)
		if l.wide.Load() {
			// The path has lost nothing for long, and the peer has said so.
			// An end that sends busyAt packets and more in a flush interval
			// makes its generations as large as the interval fills, up to
			// wideGen, with the repairs asked for: one packet in a hundred
			// of a full stream, not one in sixteen; and the packet that is
			// lost after all is rebuilt within the interval, before the far
			// end's resequencing gives it up, so that a TCP inside never
			// learns of it. An end that sends less keeps to its generations;
			// or, asked to rest, sends its datagrams as it would with no
			// error correction at all, a repair being a large part of the
			// little it sends. (Sent as the sources of generations that get
			// no repair, they could not be told complete at the far end,
			// which then asked for a repair of every one of them: more on the
			// wire than the repair it had been spared.)
			if l.perFlush >= busyAt {
				limit = max(wideGen, l.maxGen)
			} else if l.rest.Load() {
				fecOn = l.enc.Pending() > 0
			}
		}
		l.mu.Unlock()
	}
	if !fecOn {
		out := make([][]byte, len(inners))
		for i, f := range inners {
			out[i] = l.seal(f)
		}
		return out, nil
	}

	out := make([][]byte, 0, len(inners)+1)
	l.mu.Lock()
	if limit == 0 {
		limit = l.maxGen
	}
	for _, f := range inners {
		gen, idx := l.enc.AddSource(f)
		if w, ok := l.tryEmbedLocked(gen, uint16(idx), f, p, base, obfsOv); ok {
			out = append(out, w)
		} else {
			out = append(out, l.seal(BuildFecDataFrame(gen, uint16(idx), f)))
		}
		if l.enc.Pending() >= limit {
			out = append(out, l.dispatchRepairsLocked(l.closeGenLocked(), p.Win)...)
		}
	}
	l.mu.Unlock()
	return out, nil
}

// wideGen is the most sources a generation takes while the peer lets this end
// widen: the path is clean, the one repair is for the odd packet, and the
// generation is as large as a flush interval fills. More would save little
// (a repair in 128 is under one in a hundred) and leave two losses in one
// generation likelier.
const wideGen = 128

// busyAt is how many packets in a flush interval make an end widen its
// generations, and a resting end keep its repairs: from there on one repair
// to the interval is a sixteenth of what is sent or less, what a full
// generation of the usual size has always cost.
const busyAt = 16

func (l *Link) Has(c Caps) bool { return l.sess.Has(c) }

// PeerAnnounced reports whether the peer announced any capability in c.
func (l *Link) PeerAnnounced(c Caps) bool { return l.sess.PeerAnnounced(c) }

// Rebuilt counts the peer's packets that never arrived and were rebuilt from
// repairs. It only grows.
func (l *Link) Rebuilt() uint64 { return l.nRebuilt.Load() }

// Arrived is the session's count of the peer's packets: how many arrived, of
// how many the peer had sent by the highest of them (crypto.Session.Arrived).
//
// With several paths it is the count on the paths the peer's traffic comes
// by, from when there were several. The others carry keepalives, and are the
// others because they lose more: a keepalive lost on a path that carries
// nothing is not a loss of the session's traffic, and counted as one it kept
// a session on a clean path from ever being told so. The count begins again
// from nothing at that moment, which those who read it take for a new
// session's.
func (l *Link) Arrived() (got, of uint64) {
	if l.ps.watched() {
		return l.useGot.Load(), l.useOf.Load()
	}
	return l.sess.Arrived()
}

// SetHandshakeRTT notes the round trip the handshake that made the session
// took; HandshakeRTT gives it back, 0 at the end that answered. It is the
// one round trip a session knows of when it measures none (MinRTT needs the
// acknowledgements of -cc or the measurements).
func (l *Link) SetHandshakeRTT(d time.Duration) { l.hsRTT.Store(int64(d)) }

// HandshakeRTT is the round trip of the session's handshake, if this end made it.
func (l *Link) HandshakeRTT() time.Duration { return time.Duration(l.hsRTT.Load()) }

func (l *Link) streamParams() SizingParams {
	l.pmu.RLock()
	p := l.p
	p.MaxWire = l.baseMaxWire
	p.Overhead = Overhead + l.obfsOverhead
	l.pmu.RUnlock()
	p.DataHdr = StreamHdr
	return p
}

// StreamOverhead is what the datagram of a stream-layer packet adds to it.
func (l *Link) StreamOverhead() int {
	p := l.streamParams()
	return p.Overhead + StreamHdr
}

func (l *Link) MaxStreamPayload() int {
	p := l.streamParams()
	top := p.MaxWire
	if p.Win.Hi >= p.Win.Lo && p.Win.Hi > 0 && p.Win.Hi >= top {
		top = p.Win.Lo - 1
	}
	return top - p.Overhead - StreamHdr
}

func (l *Link) EncodeStream(token uint32, pkt []byte) ([]byte, error) {
	b, _, err := l.EncodeStreamInto(nil, 0, token, pkt)
	return b, err
}

// EncodeStreamInto encodes and seals a TypeStream packet into dst (growing if needed),
// leaving headroom bytes free at the start of the returned slice.
func (l *Link) EncodeStreamInto(dst []byte, headroom int, token uint32, pkt []byte) ([]byte, uint8, error) {
	if l.PQPending() {
		return nil, 0, ErrNotReady
	}
	p := l.streamParams()
	padTo, ok := p.PlanSingle(len(pkt))
	if !ok {
		if _, err := p.Plan(len(pkt)); err != nil {
			return nil, 0, err
		}
		return nil, 0, fmt.Errorf("tsubasa: stream packet of %d B does not fit one datagram", len(pkt))
	}
	total := headroom + 12 + padTo + tagSize
	var out []byte
	if cap(dst) < total {
		out = make([]byte, total)
	} else {
		out = dst[:total]
	}
	inner := out[headroom+12 : headroom+12+padTo]
	inner[0] = byte(TypeStream)
	binary.BigEndian.PutUint16(inner[1:3], uint16(len(pkt)))
	binary.BigEndian.PutUint32(inner[3:7], token)
	copy(inner[StreamHdr:], pkt)
	if padTo > StreamHdr+len(pkt) {
		clear(inner[StreamHdr+len(pkt):])
	}
	now := time.Now()
	if l.ps.watched() {
		l.ps.lastData.Store(now.UnixNano())
	}
	path := l.ps.pickSteady()
	sealed, ctr := l.sess.SealPathInPlace(out[headroom:], path, padTo)
	if l.timed.Load() {
		l.paths[path].est.OnSend(ctr, len(sealed), now)
		l.ps.noteSend(path, now)
	}
	return out[:total], path, nil
}

func (l *Link) tryEmbedLocked(gen uint32, idx uint16, inner []byte, p SizingParams, base, obfsOv int) ([]byte, bool) {
	if !l.embedFEC.Load() || len(l.pendingRepairs) == 0 {
		return nil, false
	}
	ovh := Overhead + obfsOv
	it := l.pendingRepairs[0]
	plain := FecDataRHdr + len(inner) + EmbRepairHdr + len(it.coded)
	wire := ovh + plain
	if wire > base {
		return nil, false
	}
	padPlain := plain
	if p.Win.Hi >= p.Win.Lo && p.Win.Hi > 0 && wire >= p.Win.Lo && wire <= p.Win.Hi {
		padWire := p.Win.Hi + 1
		if padWire > base {
			return nil, false
		}
		padPlain = padWire - ovh
	}
	w, err := BuildFecDataRFrame(gen, idx, inner, it.gen, it.k, it.e, it.seed, it.coded, padPlain)
	if err != nil {
		return nil, false
	}
	l.pendingRepairs = l.pendingRepairs[1:]
	return l.seal(w), true
}

func (l *Link) buildInners(app []byte, chunks []Chunk) ([][]byte, error) {
	seq := l.sendSeq.Add(1) - 1
	if len(chunks) == 1 && !chunks[0].Frag {
		f, err := BuildDataFrame(app, seq, chunks[0].PadTo)
		if err != nil {
			return nil, err
		}
		return [][]byte{f}, nil
	}
	l.mu.Lock()
	mid := l.nextMsgID
	l.nextMsgID++
	l.mu.Unlock()
	total := uint16(len(app))
	out := make([][]byte, 0, len(chunks))
	for _, c := range chunks {
		f, err := BuildFragFrame(mid, seq, uint16(c.Off), total, app[c.Off:c.Off+c.Len], c.PadTo)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func (l *Link) Flush() [][]byte {
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.perFlush += (float64(l.sinceFlush) - l.perFlush) / 4 // over the last few intervals
	l.sinceFlush = 0
	if l.harqOn {
		l.enc.Expire()
	}
	var out [][]byte
	if l.enc.Pending() > 0 {
		out = append(out, l.dispatchRepairsLocked(l.closeGenLocked(), win)...)
	}
	for _, it := range l.pendingRepairs {
		out = append(out, l.sealRepairLocked(it, win))
	}
	l.pendingRepairs = l.pendingRepairs[:0]
	return out
}

func (l *Link) closeGenLocked() []repairItem {
	k := l.enc.Pending()
	metas, coded := l.enc.Seal(l.redundancy)
	if l.harqOn {
		if l.harqTokens += l.harq.Share * float64(k); l.harqTokens > harqBurst {
			l.harqTokens = harqBurst
		}
	}
	if len(metas) == 0 {
		return nil
	}
	l.nGensSealed.Add(1)
	l.nSourcesSealed.Add(uint64(k))
	l.nRepairsMade.Add(uint64(len(metas)))
	items := make([]repairItem, len(metas))
	for i, m := range metas {
		items[i] = repairItem{gen: m.Gen, k: m.K, e: m.E, seed: m.Seed, coded: coded[i]}
	}
	return items
}

func (l *Link) dispatchRepairsLocked(items []repairItem, win Window) [][]byte {
	if len(items) == 0 {
		return nil
	}
	if !l.embedFEC.Load() {
		out := make([][]byte, 0, len(items))
		for _, it := range items {
			out = append(out, l.sealRepairLocked(it, win))
		}
		return out
	}
	l.pendingRepairs = append(l.pendingRepairs, items...)
	const maxPending = 64
	var out [][]byte
	for len(l.pendingRepairs) > maxPending {
		out = append(out, l.sealRepairLocked(l.pendingRepairs[0], win))
		l.pendingRepairs = l.pendingRepairs[1:]
	}
	return out
}

func (l *Link) sealRepairLocked(it repairItem, win Window) []byte {
	l.pmu.RLock()
	base := l.baseMaxWire
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()
	rp := SizingParams{
		Overhead: Overhead + obfsOv,
		DataHdr:  FecRepairHdr,
		FragHdr:  FecRepairHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   PolicyPadUp,
	}
	padTo := FecRepairHdr + int(it.e)
	if plan, err := rp.Plan(int(it.e)); err == nil && len(plan) == 1 {
		padTo = plan[0].PadTo
	}
	return l.seal(BuildFecRepairFrame(it.gen, it.k, it.e, it.seed, it.coded, padTo))
}

func (l *Link) EncodeProbe(gen uint32, targetWire int) ([]byte, error) {
	if targetWire > 0xFFFF {
		targetWire = 0xFFFF
	}
	l.pmu.RLock()
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()
	plain := targetWire - Overhead - obfsOv
	if plain < 0 {
		return nil, fmt.Errorf("tsubasa: probe target %d below overhead %d", targetWire, Overhead+obfsOv)
	}
	return l.seal(BuildProbeFrame(gen, uint16(targetWire), plain)), nil
}

func (l *Link) EncodeProbeReq(gen uint32, specs []ProbeSpec) ([]byte, error) {
	pl, err := BuildProbeReqFrame(gen, specs, 0)
	if err != nil {
		return nil, err
	}
	return l.seal(pl), nil
}

func (l *Link) EncodeShapeCfg(win Window, maxWire int) []byte {
	return l.seal(BuildShapeCfgFrame(u16Clamp(win.Lo), u16Clamp(win.Hi), u16Clamp(maxWire), 0))
}

func (l *Link) EncodeFecCfg(redundancy, lossPPM int) []byte {
	var flags uint8
	if l.harqOn {
		flags |= FecCfgHARQ
	}
	return l.seal(BuildFecCfgFrame(u16Clamp(redundancy), lossPPMToQ16(lossPPM), flags, 0))
}

// EncodeFecWide is EncodeFecCfg on a path that has lost nothing for long:
// the peer may widen its generations (Encode).
func (l *Link) EncodeFecWide(redundancy, lossPPM int) []byte {
	flags := FecCfgWide
	if l.harqOn {
		flags |= FecCfgHARQ
	}
	return l.seal(BuildFecCfgFrame(u16Clamp(redundancy), lossPPMToQ16(lossPPM), flags, 0))
}

// EncodeFecRest seals a FECCFG that asks the peer to rest, until a FECCFG
// without the flag: to send repairs only where they cost little (Encode).
// redundancy is what a peer that predates the flag is left sending.
func (l *Link) EncodeFecRest(redundancy int) []byte {
	flags := FecCfgRest
	if l.harqOn {
		flags |= FecCfgHARQ
	}
	return l.seal(BuildFecCfgFrame(u16Clamp(redundancy), 0, flags, 0))
}

// EncodeFecKeep seals the FECCFG of an end that has counted nothing of its
// peer's on this session yet: it says whether this end answers NACKs, ends a
// rest, and leaves the peer sending the repairs it sends -- which, on a
// session made in place of another, are those the other was asked for
// (InheritFEC) -- unless that is fewer than least, the fewest this end will
// have. wide says the path has earned wider generations all the same (a
// session in place of another). A peer that predates the flag sends least.
func (l *Link) EncodeFecKeep(least int, wide bool) []byte {
	flags := FecCfgKeep
	if wide {
		flags |= FecCfgWide
	}
	if l.harqOn {
		flags |= FecCfgHARQ
	}
	return l.seal(BuildFecCfgFrame(u16Clamp(least), 0, flags, 0))
}

// Resting says whether the peer has asked this end to rest for now.
func (l *Link) Resting() bool { return l.rest.Load() }

func (l *Link) SegmentStatus() HopStatus {
	return HopStatus{
		Hop:    0,
		MinRTT: l.MinRTT(),
		Loss:   l.Loss(),
		BtlBw:  l.BtlBw(),
		Win:    l.Params().Win,
	}
}

func (l *Link) EncodeStatus(hs HopStatus) []byte {
	ms := hs.MinRTT.Milliseconds()
	if ms < 0 {
		ms = 0
	} else if ms > 0xFFFF {
		ms = 0xFFFF
	}
	lossQ := int64(hs.Loss*65535 + 0.5)
	if lossQ < 0 {
		lossQ = 0
	} else if lossQ > 0xFFFF {
		lossQ = 0xFFFF
	}
	kbps := int64(hs.BtlBw*8/1000 + 0.5)
	if kbps < 0 {
		kbps = 0
	} else if kbps > 0xFFFFFFFF {
		kbps = 0xFFFFFFFF
	}
	hop := hs.Hop
	if hop < 0 {
		hop = 0
	} else if hop > 0xFF {
		hop = 0xFF
	}
	return l.seal(BuildStatusFrame(uint8(hop), uint16(ms), uint16(lossQ),
		uint32(kbps), u16Clamp(hs.Win.Lo), u16Clamp(hs.Win.Hi), 0))
}

func u16Clamp(n int) uint16 {
	if n <= 0 {
		return 0
	}
	if n > 0xFFFF {
		return 0xFFFF
	}
	return uint16(n)
}

func lossPPMToQ16(ppm int) uint16 {
	if ppm <= 0 {
		return 0
	}
	if ppm >= 1_000_000 {
		return 0xFFFF
	}
	return uint16((int64(ppm)*0xFFFF + 500_000) / 1_000_000)
}

func lossQ16ToPPM(q uint16) int {
	return int((int64(q)*1_000_000 + 0x7FFF) / 0xFFFF)
}

func (l *Link) Loss() float64 {
	if l.dec == nil {
		return 0
	}
	return l.dec.Loss()
}

// SymbolsArrived counts the FEC symbols received from the peer: sources and
// repairs, a source-and-repair frame as two.
func (l *Link) SymbolsArrived() uint64 { return l.symbolsIn.Load() }

func (l *Link) InboundLossSample() (loss float64, symbols int) {
	if l.dec == nil {
		return 0, 0
	}
	return l.dec.LossSample()
}

func (l *Link) PeerGenerationSize() float64 {
	if l.dec == nil {
		return 0
	}
	return l.dec.SourceK()
}

func (l *Link) Redundancy() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.redundancy
}

func (l *Link) AnswerNack(entries []NackEntry) [][]byte {
	l.pmu.RLock()
	win := l.p.Win
	l.pmu.RUnlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.harqOn {
		return nil
	}
	spare := 0
	if l.egressPPM.Load() >= harqSparePPM {
		spare = 1
	}
	var out [][]byte
	for _, e := range entries {
		if int(e.Try) < l.answered[e.Gen] {
			continue
		}
		k, kept := l.enc.Kept(e.Gen)
		if !kept {
			continue
		}
		n := k - int(e.Have) + spare
		if e.Try > 0 {
			n++
		}
		if n < 1 {
			n = 1
		}
		if budget := int(l.harqTokens); n > budget {
			n = budget
		}
		if n <= 0 {
			break
		}
		metas, coded := l.enc.MoreRepairs(e.Gen, n)
		if len(metas) == 0 {
			continue
		}
		l.answered[e.Gen] = int(e.Try) + 1
		l.harqTokens -= float64(len(metas))
		l.nAnswered.Add(uint64(len(metas)))
		for i, m := range metas {
			out = append(out, l.sealRepairLocked(repairItem{gen: m.Gen, k: m.K, e: m.E, seed: m.Seed, coded: coded[i]}, win))
		}
	}
	if len(l.answered) > harqKeepGens {
		for g := range l.answered {
			if _, kept := l.enc.Kept(g); !kept {
				delete(l.answered, g)
			}
		}
	}
	return out
}

func (l *Link) NackScan() [][]byte {
	if !l.harqOn || !l.peerHARQ.Load() {
		return nil
	}
	now := time.Now()
	wait := 2 * l.slowestRTT()
	if wait < harqMinWait {
		wait = harqMinWait
	}
	var entries []NackEntry
	l.decodeMu.Lock()
	l.dec.Expire()
	short := l.dec.Shortfalls(nackScanMax)
	newest, _ := l.dec.Newest()
	live := make(map[uint32]struct{}, len(short))
	for _, s := range short {
		live[s.Gen] = struct{}{}
		if newest-s.Gen < 2 && (s.Unseen || s.Idle < l.harq.Settle) {
			continue
		}
		st := l.nacks[s.Gen]
		switch {
		case st.sent == 1 && now.Sub(st.last) < harqCopyGap:
			continue
		case st.sent >= 2 && now.Sub(st.last) < wait:
			continue
		case st.sent >= 2:
			st.try, st.sent = st.try+1, 0
		}
		if st.try >= l.harq.Tries {
			l.nacks[s.Gen] = st
			continue
		}
		entries = append(entries, NackEntry{Gen: s.Gen, Have: u16Clamp(s.Have), Try: uint8(st.try)})
		st.sent++
		st.last = now
		l.nacks[s.Gen] = st
	}
	for g := range l.nacks {
		if _, ok := live[g]; !ok {
			delete(l.nacks, g)
		}
	}
	l.decodeMu.Unlock()

	if len(entries) == 0 {
		return nil
	}
	l.nNacks.Add(uint64(len(entries)))
	var out [][]byte
	for len(entries) > 0 {
		n := len(entries)
		if n > nackPerFrame {
			n = nackPerFrame
		}
		if w := l.sealNack(entries[:n]); w != nil {
			out = append(out, w)
		}
		entries = entries[n:]
	}
	return out
}

func (l *Link) sealNack(entries []NackEntry) []byte {
	l.pmu.RLock()
	win, base, obfsOv := l.p.Win, l.baseMaxWire, l.obfsOverhead
	l.pmu.RUnlock()
	payload := NackEntryLen * len(entries)
	rp := SizingParams{
		Overhead: Overhead + obfsOv,
		DataHdr:  NackHdr,
		FragHdr:  NackHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   PolicyPadUp,
	}
	padTo := NackHdr + payload
	if plan, err := rp.Plan(payload); err == nil && len(plan) == 1 {
		padTo = plan[0].PadTo
	}
	pl, err := BuildNackFrame(entries, padTo)
	if err != nil {
		return nil
	}
	return l.seal(pl)
}

// Decode authenticates one wire datagram and returns the resulting events.
func (l *Link) Decode(wire []byte) ([]Event, error) {
	evs, _, err := l.decode(wire)
	return evs, err
}

// DecodeOn is Decode that also says which path the datagram came on, and
// whether it is the newest to have come on that path: where a path's packets
// come from is taken from the newest, so that one that was overtaken on the
// way does not move the path back to a flow it has left.
func (l *Link) DecodeOn(wire []byte) (evs []Event, path uint8, newest bool, err error) {
	evs, pk, err := l.decode(wire)
	return evs, pk.Path, pk.newest, err
}

// arrival is what decode learned of a datagram besides its events.
type arrival struct {
	PacketMeta
	newest bool // no later packet of its path had arrived
}

// DecodeOnInto decrypts wire into caller-owned rxBuf without holding l.decodeMu
// during AEAD decryption, allowing concurrent receive loops across paths.
// When onStream != nil, TypeStream frames invoke onStream directly with no Event slice allocation.
func (l *Link) DecodeOnInto(rxBuf, wire []byte, now time.Time, onStream func(token uint32, data []byte)) ([]Event, uint8, []byte, error) {
	var dst []byte
	if rxBuf != nil {
		dst = rxBuf[:0]
	}
	pl, pk, err := l.sess.OpenPacketInto(dst, wire)
	if err != nil {
		if l.diag != nil && errors.Is(err, ErrReplay) {
			// Refused by the anti-replay window after authenticating. A too-old
			// refusal is a packet that did arrive, only later than the window
			// remembers; it is lost all the same, but the fix is the window, not
			// the code, so it must not hide inside the channel-loss figure.
			l.diag.Replay(errors.Is(err, ErrReplayTooOld))
		}
		return nil, pk.Path, rxBuf, err
	}
	evs, _, err := l.postOpen(wire, pk, pl, now, onStream, true)
	return evs, pk.Path, pl, err
}

func (l *Link) decode(wire []byte) ([]Event, arrival, error) {
	l.decodeMu.Lock()
	defer l.decodeMu.Unlock()
	var dst []byte
	if l.rxBuf != nil {
		dst = l.rxBuf[:0]
	}
	pl, pk, err := l.sess.OpenPacketInto(dst, wire)
	arr := arrival{PacketMeta: pk}
	if err != nil {
		if l.diag != nil && errors.Is(err, ErrReplay) {
			l.diag.Replay(errors.Is(err, ErrReplayTooOld))
		}
		return nil, arr, err
	}
	l.rxBuf = pl
	evs, newest, err := l.postOpen(wire, pk, pl, time.Time{}, nil, false)
	arr.newest = newest
	return evs, arr, err
}

func (l *Link) postOpen(wire []byte, pk PacketMeta, pl []byte, now time.Time, onStream func(token uint32, data []byte), lockRoute bool) ([]Event, bool, error) {
	f, perr := ParseFrame(pl)
	if l.pq != nil {
		isKEM := perr == nil && f.Type == TypeKEM
		if isKEM != !pk.Upgraded {
			return nil, false, ErrFirstKeys
		}
		if isKEM {
			if reply := l.pqHandle(f); len(reply) > 0 {
				return []Event{{Type: EventReply, Reply: reply}}, false, nil
			}
			return nil, false, nil
		}
		l.pq.confirm()
	}
	newest := false
	if len(wire) >= 12 {
		if now.IsZero() {
			now = time.Now()
		}
		ctr := binary.BigEndian.Uint64(wire[4:12])
		traffic := false
		if perr == nil {
			switch f.Type {
			case TypeData, TypeFrag, TypeFecData, TypeFecDataR, TypeFecRepair, TypeStream:
				traffic = true
			}
		}
		l.rmu.Lock()
		p := l.paths[pk.Path]
		ahead := uint64(0) // how many numbers the path's highest moved on by
		if p.pkts == 0 || ctr > p.high {
			ahead = 1
			if p.pkts > 0 {
				ahead = ParseCounter(ctr).Number - ParseCounter(p.high).Number
			}
			p.high, p.highAt = ctr, now
			newest = true
		}
		p.pkts++
		p.bytes += uint64(len(wire))
		if perr != nil || f.Type != TypeAck {
			p.owed = true
		}
		multi := l.ps.watched()
		if multi {
			p.in.Add(ParseCounter(p.high).Number, p.pkts, now)
			if traffic {
				p.dataAt = now
			}
			if !p.dataAt.IsZero() && now.Sub(p.dataAt) < busyFor {
				// A path the peer's traffic comes by: what arrives on it, and
				// what does not, is what Arrived counts.
				l.useGot.Add(1)
				l.useOf.Add(ahead)
			}
		}
		l.rmu.Unlock()
		if l.diag != nil && pk.Path == 0 {
			l.diag.Wire(pk.Number)
		}
		l.pathHeard(pk.Path)
		if traffic && multi {
			// The peer's traffic makes this a link in use as much as this end's
			// own does: what this end sends back for it -- repairs, requests for
			// repairs, how much redundancy to add -- should go on good paths too.
			l.ps.lastData.Store(now.UnixNano())
		}
	}
	if perr != nil {
		return nil, newest, perr
	}
	if f.Type == TypeStream && onStream != nil {
		onStream(f.Token, append([]byte(nil), f.Data...))
		return nil, newest, nil
	}
	if lockRoute {
		l.decodeMu.Lock()
		evs := l.route(f)
		l.decodeMu.Unlock()
		return evs, newest, nil
	}
	return l.route(f), newest, nil
}

func (l *Link) route(f Frame) []Event {
	switch f.Type {
	case TypeData, TypeFrag:
		evs := l.routeData(f)
		l.count(evs, false)
		return evs
	case TypeProbeReq:
		return []Event{{Type: EventProbeReq, Gen: f.Gen, Specs: f.Specs}}
	case TypeProbe:
		return []Event{{Type: EventProbe, Gen: f.Gen, ProbeSize: int(f.ProbeSize)}}
	case TypeShapeCfg:
		return []Event{{Type: EventShapeCfg, Win: Window{Lo: int(f.WinLo), Hi: int(f.WinHi)}, MaxWire: int(f.MaxWire)}}
	case TypeFecCfg:
		l.peerHARQ.Store(f.FecFlags&FecCfgHARQ != 0)
		l.rest.Store(f.FecFlags&FecCfgRest != 0)
		l.wide.Store(f.FecFlags&(FecCfgRest|FecCfgWide) != 0)
		if f.FecFlags&FecCfgKeep != 0 {
			// The peer has counted nothing: what was asked before stands, if
			// it is no less than the least the peer will have.
			l.mu.Lock()
			if l.redundancy < int(f.Redundancy) {
				l.redundancy = min(int(f.Redundancy), l.maxGen)
			}
			l.mu.Unlock()
			return nil
		}
		return []Event{{Type: EventFecCfg, Redundancy: int(f.Redundancy), LossPPM: lossQ16ToPPM(f.FecLossQ16)}}
	case TypeNack:
		return []Event{{Type: EventNack, Nacks: f.Nacks}}
	case TypeStatus:
		return []Event{{Type: EventStatus, Status: HopStatus{
			Hop:    int(f.Hop),
			MinRTT: time.Duration(f.MinRTTms) * time.Millisecond,
			Loss:   float64(f.LossQ16) / 65535,
			BtlBw:  float64(f.BtlBwKbps) * 1000 / 8,
			Win:    Window{Lo: int(f.WinLo), Hi: int(f.WinHi)},
		}}}
	case TypeAck:
		if f.Ack.Path >= MaxPaths {
			return nil
		}
		now := time.Now()
		l.timed.Store(true)
		p := l.paths[f.Ack.Path]
		l.pathReporting(f.Ack.Path, now)
		sample := p.est.OnAck(AckSample{
			Ctr:     f.Ack.Ctr,
			Number:  ParseCounter(f.Ack.Ctr).Number,
			Packets: f.Ack.Packets,
			Bytes:   f.Ack.Bytes,
			RecvAt:  time.Duration(f.Ack.RecvAt) * time.Microsecond,
			Hold:    time.Duration(f.Ack.Hold) * time.Microsecond,
		}, now)
		if sample.RTT > 0 {
			minRTT := p.est.MinRTT()
			l.ccMu.Lock()
			p.copa.Step(minRTT+sample.Queue, minRTT, now)
			p.copa.SetBtlBw(p.est.BtlBw())
			l.ccMu.Unlock()
		}
		l.pathAcked(f.Ack.Path, now)
		return nil
	case TypeKeepalive:
		ev := Event{Type: EventKeepalive}
		switch f.Keep {
		case KeepInPlace:
			ev.InPlaceOf = f.Data
		case KeepMoved:
			ev.Token = f.Token
		}
		return []Event{ev}
	case TypePorts:
		if f.Ports == nil {
			return []Event{{Type: EventPortsAsk, Carry: int(f.Carry)}}
		}
		return []Event{{Type: EventPorts, Ports: f.Ports}}
	case TypeStream:
		return []Event{{Type: EventStream, Data: append([]byte(nil), f.Data...), Token: f.Token}}
	case TypeFecData:
		if l.diag != nil {
			l.diag.GenSeen(f.FecGen)
		}
		if l.dec == nil {
			evs := l.routeInner(f.Data)
			l.count(evs, false)
			return evs
		}
		if int(f.FecIdx) >= fec.MaxGenK {
			return nil
		}
		var evs []Event
		l.symbolsIn.Add(1)
		for _, r := range l.dec.AddSource(f.FecGen, int(f.FecIdx), f.Data) {
			e := l.routeInner(r.Payload)
			l.count(e, r.Reconstructed)
			evs = append(evs, e...)
		}
		return evs
	case TypeFecRepair:
		if l.diag != nil {
			l.diag.GenSeen(f.FecGen)
		}
		if l.dec == nil || int(f.FecK) > fec.MaxGenK {
			return nil
		}
		var evs []Event
		l.symbolsIn.Add(1)
		for _, r := range l.dec.AddRepair(fec.RepairMeta{Gen: f.FecGen, K: f.FecK, E: f.FecE, Seed: f.FecSeed}, f.Data) {
			e := l.routeInner(r.Payload)
			l.count(e, r.Reconstructed)
			evs = append(evs, e...)
		}
		return evs
	case TypeFecDataR:
		if l.diag != nil {
			l.diag.GenSeen(f.FecGen)
			l.diag.GenSeen(f.FecRGen)
		}
		if l.dec == nil {
			evs := l.routeInner(f.Data)
			l.count(evs, false)
			return evs
		}
		if int(f.FecIdx) >= fec.MaxGenK || int(f.FecK) > fec.MaxGenK {
			return nil
		}
		var evs []Event
		l.symbolsIn.Add(1)
		for _, r := range l.dec.AddSource(f.FecGen, int(f.FecIdx), f.Data) {
			e := l.routeInner(r.Payload)
			l.count(e, r.Reconstructed)
			evs = append(evs, e...)
		}
		l.symbolsIn.Add(1)
		for _, r := range l.dec.AddRepair(fec.RepairMeta{Gen: f.FecRGen, K: f.FecK, E: f.FecE, Seed: f.FecSeed}, f.Repair) {
			e := l.routeInner(r.Payload)
			l.count(e, r.Reconstructed)
			evs = append(evs, e...)
		}
		return evs
	default:
		return nil
	}
}

func (l *Link) count(evs []Event, reconstructed bool) {
	if reconstructed {
		l.nRebuilt.Add(1)
	}
	for _, ev := range evs {
		if ev.Type == EventData {
			l.nDelivered.Add(1)
			if reconstructed {
				l.nRecovered.Add(1)
			}
		}
	}
}

func (l *Link) routeData(f Frame) []Event {
	switch f.Type {
	case TypeData:
		if l.diag != nil {
			l.diag.App(f.Seq)
		}
		return []Event{{Type: EventData, Data: append([]byte(nil), f.Data...), Seq: f.Seq, Ordered: true}}
	case TypeFrag:
		if msg, done := l.re.Push(f); done {
			if l.diag != nil {
				l.diag.App(f.Seq)
			}
			return []Event{{Type: EventData, Data: msg, Seq: f.Seq, Ordered: true}}
		}
		if l.diag != nil {
			l.diag.Frag(f.Seq)
		}
	}
	return nil
}

func (l *Link) routeInner(inner []byte) []Event {
	f, err := ParseFrame(inner)
	if err != nil {
		return nil
	}
	return l.routeData(f)
}

func (l *Link) Keepalive() []byte {
	return l.seal(BuildKeepaliveFrame(1))
}

// KeepaliveInPlaceOf is a keepalive on l that says l takes the place of old, a
// session of the same end with the same peer: it carries a datagram of old
// that names l, which only an end with the keys of both sessions can make.
func (l *Link) KeepaliveInPlaceOf(old *Link) []byte {
	return l.seal(BuildKeepInPlace(old.seal(BuildKeepMoved(l.ID()))))
}

// MovedTo says whether datagram is one of this session's that says its
// sender has moved to session sid: what a KeepaliveInPlaceOf carries.
func (l *Link) MovedTo(datagram []byte, sid uint32) bool {
	evs, err := l.Decode(datagram)
	if err != nil {
		return false
	}
	for _, ev := range evs {
		if ev.Type == EventKeepalive && ev.InPlaceOf == nil && ev.Token == sid && sid != 0 {
			return true
		}
	}
	return false
}

// EncodePortsAsk seals the question of which ports the peer listens on, with
// the most paths that may carry traffic at once (0: no limit). A peer with
// ports to draw flows from keeps to that in its own sending, as this end
// then does in its own (Carry).
func (l *Link) EncodePortsAsk(carry int) []byte {
	return l.seal(BuildPortsAsk(uint8(min(max(carry, 0), 255))))
}

// EncodePortsOn seals the answer, for the path the question came by.
func (l *Link) EncodePortsOn(path uint8, ports []uint16) []byte {
	return l.sealOn(path, BuildPorts(ports))
}

// KeepaliveOn is a keepalive sealed for one path of the session: the answer
// to a keepalive goes back the way that one came.
func (l *Link) KeepaliveOn(path uint8) []byte {
	return l.sealOn(path, BuildKeepaliveFrame(1))
}
