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
}

type pathState struct {
	est    *Estimator
	copa   *Copa
	high   uint64
	highAt time.Time
	pkts   uint64
	bytes  uint64
	owed   bool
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

	embedFEC  atomic.Bool
	egressPPM atomic.Int64

	harqOn     bool
	harq       HARQConfig
	peerHARQ   atomic.Bool
	answered   map[uint32]int
	harqTokens float64
	nacks      map[uint32]nackState
	nNacks     atomic.Uint64
	nAnswered  atomic.Uint64

	paths  [MaxPaths]*pathState
	ps     pathSet
	acksOn atomic.Bool
	epoch  time.Time
	rmu    sync.Mutex

	nDelivered     atomic.Uint64
	nRecovered     atomic.Uint64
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
		l.paths[i] = &pathState{est: NewEstimator(), copa: NewCopa(0.5)}
	}
	l.ps.init()
	if sess.Has(CapPQ) {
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

func (l *Link) seal(pl []byte) []byte {
	return l.sealOn(l.ps.pick(), pl)
}

func (l *Link) sealOn(path uint8, pl []byte) []byte {
	wire := l.sess.SealPath(path, pl)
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

func (l *Link) EnableAcks() { l.acksOn.Store(true) }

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
	if l.ps.multi.Load() {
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
	if !fecOn {
		out := make([][]byte, len(inners))
		for i, f := range inners {
			out[i] = l.seal(f)
		}
		return out, nil
	}

	out := make([][]byte, 0, len(inners)+1)
	l.mu.Lock()
	for _, f := range inners {
		gen, idx := l.enc.AddSource(f)
		if w, ok := l.tryEmbedLocked(gen, uint16(idx), f, p, base, obfsOv); ok {
			out = append(out, w)
		} else {
			out = append(out, l.seal(BuildFecDataFrame(gen, uint16(idx), f)))
		}
		if l.enc.Pending() >= l.maxGen {
			out = append(out, l.dispatchRepairsLocked(l.closeGenLocked(), p.Win)...)
		}
	}
	l.mu.Unlock()
	return out, nil
}

func (l *Link) Has(c Caps) bool { return l.sess.Has(c) }

func (l *Link) streamParams() SizingParams {
	l.pmu.RLock()
	p := l.p
	p.MaxWire = l.baseMaxWire
	p.Overhead = Overhead + l.obfsOverhead
	l.pmu.RUnlock()
	p.DataHdr = StreamHdr
	return p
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
	if l.ps.multi.Load() {
		l.ps.lastData.Store(now.UnixNano())
	}
	path := l.ps.pickSteady()
	sealed, ctr := l.sess.SealPathInPlace(out[headroom:], path, padTo)
	l.paths[path].est.OnSend(ctr, len(sealed), now)
	l.ps.noteSend(path, now)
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

func (l *Link) Decode(wire []byte) ([]Event, error) {
	evs, _, err := l.DecodeOn(wire)
	return evs, err
}

func (l *Link) DecodeOn(wire []byte) ([]Event, uint8, error) {
	evs, pk, err := l.decode(wire)
	return evs, pk.Path, err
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
		if l.diag != nil {
			if errors.Is(err, ErrReplay) {
				l.diag.Replay(false)
			} else if errors.Is(err, ErrReplayTooOld) {
				l.diag.Replay(true)
			}
		}
		return nil, pk.Path, rxBuf, err
	}
	evs, err := l.postOpen(wire, pk, pl, now, onStream, true)
	return evs, pk.Path, pl, err
}

func (l *Link) decode(wire []byte) ([]Event, PacketMeta, error) {
	l.decodeMu.Lock()
	defer l.decodeMu.Unlock()
	var dst []byte
	if l.rxBuf != nil {
		dst = l.rxBuf[:0]
	}
	pl, pk, err := l.sess.OpenPacketInto(dst, wire)
	if err != nil {
		if l.diag != nil {
			if errors.Is(err, ErrReplay) {
				l.diag.Replay(false)
			} else if errors.Is(err, ErrReplayTooOld) {
				l.diag.Replay(true)
			}
		}
		return nil, pk, err
	}
	l.rxBuf = pl
	evs, err := l.postOpen(wire, pk, pl, time.Time{}, nil, false)
	return evs, pk, err
}

func (l *Link) postOpen(wire []byte, pk PacketMeta, pl []byte, now time.Time, onStream func(token uint32, data []byte), lockRoute bool) ([]Event, error) {
	f, perr := ParseFrame(pl)
	if l.pq != nil {
		isKEM := perr == nil && f.Type == TypeKEM
		if isKEM != !pk.Upgraded {
			return nil, ErrFirstKeys
		}
		if isKEM {
			if reply := l.pqHandle(f); len(reply) > 0 {
				return []Event{{Type: EventReply, Reply: reply}}, nil
			}
			return nil, nil
		}
		l.pq.confirm()
	}
	if len(wire) >= 12 {
		if now.IsZero() {
			now = time.Now()
		}
		ctr := binary.BigEndian.Uint64(wire[4:12])
		l.rmu.Lock()
		p := l.paths[pk.Path]
		if p.pkts == 0 || ctr > p.high {
			p.high, p.highAt = ctr, now
		}
		p.pkts++
		p.bytes += uint64(len(wire))
		if perr != nil || f.Type != TypeAck {
			p.owed = true
		}
		l.rmu.Unlock()
		if l.diag != nil && pk.Path == 0 {
			l.diag.Wire(pk.Number)
		}
		l.pathHeard(pk.Path)
		if perr == nil && l.ps.multi.Load() {
			switch f.Type {
			case TypeData, TypeFrag, TypeFecData, TypeFecDataR, TypeFecRepair, TypeStream:
				l.ps.lastData.Store(now.UnixNano())
			}
		}
	}
	if perr != nil {
		return nil, perr
	}
	if f.Type == TypeStream && onStream != nil {
		onStream(f.Token, append([]byte(nil), f.Data...))
		return nil, nil
	}
	if lockRoute {
		l.decodeMu.Lock()
		evs := l.route(f)
		l.decodeMu.Unlock()
		return evs, nil
	}
	return l.route(f), nil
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
		return []Event{{Type: EventKeepalive}}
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
		for _, r := range l.dec.AddSource(f.FecGen, int(f.FecIdx), f.Data) {
			e := l.routeInner(r.Payload)
			l.count(e, r.Reconstructed)
			evs = append(evs, e...)
		}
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
