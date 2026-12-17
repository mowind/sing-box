package rstream

import (
	"math/rand"
	"time"
)

type bbr struct {
	mss      int
	initCwnd int

	mode       bbrMode
	pacingGain float64
	cwndGain   float64

	bw     maxFilter
	minRTT time.Duration
	minAt  time.Time

	round         uint64
	nextRoundAt   uint64
	fullBw        float64
	fullBwRounds  int
	filled        bool
	pathSampled   bool
	cycleIdx      int
	cycleAt       time.Time
	probeRTTUntil time.Time
	probeRTTFrom  uint64
	rng           *rand.Rand

	roundMinRTT   time.Duration
	inflatedRound int
	hold          bool
	ceiling       float64

	fate       [3]phaseFate
	lossDown   float64
	lossUp     float64
	fateRuns   int
	cruiseRuns int
	congested  bool

	roundFate  phaseFate
	roundAt    time.Time
	lastRound  float64
	prevRound  float64
	lossRounds int
}

type phaseFate struct{ delivered, lost float64 }

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	bbrHighGain        = 2.885
	maxRandomLoss      = 0.30
	lossRoundPackets   = 32
	lossRoundsOver     = 2
	alikeShare         = 0.6
	startupQueueRTT    = 1.25
	cssGain            = 1 + (bbrHighGain-1)/4
	startupQueueRounds = 3
	bwRounds           = 10
	minRTTWindow       = 10 * time.Second
	probeRTTTime       = 200 * time.Millisecond
	minCwndPackets     = 4
	initCwndPackets    = 32
)

func (m bbrMode) String() string {
	switch m {
	case bbrStartup:
		return "startup"
	case bbrDrain:
		return "drain"
	case bbrProbeBW:
		return "probe-bw"
	case bbrProbeRTT:
		return "probe-rtt"
	}
	return "?"
}

var probeBWGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

func newBBR(mss int) *bbr {
	b := &bbr{mss: mss, initCwnd: initCwndPackets * mss, rng: rand.New(rand.NewSource(time.Now().UnixNano()))}
	b.enterStartup()
	return b
}

func (b *bbr) enterStartup() {
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, bbrHighGain, bbrHighGain
}

type rateSample struct {
	rate           float64
	priorDelivered uint64
	appLimited     bool
	rtt            time.Duration
}

func (b *bbr) onAck(now time.Time, delivered uint64, rs rateSample, inflight int) {
	if rs.rtt > 0 && (b.roundMinRTT == 0 || rs.rtt < b.roundMinRTT) {
		b.roundMinRTT = rs.rtt
	}
	if rs.priorDelivered >= b.nextRoundAt {
		b.round++
		b.nextRoundAt = delivered
		b.checkFullPipe(rs)
		b.checkStartupQueue()
		b.roundMinRTT = 0
		f := b.roundFate
		b.prevRound, b.lastRound = b.lastRound, 0
		if d := now.Sub(b.roundAt); !b.roundAt.IsZero() && d > 0 {
			b.lastRound = f.delivered / d.Seconds()
		}
		if f.delivered+f.lost >= float64(lossRoundPackets*b.mss) && f.lost > f.delivered {
			b.lossRounds++
		} else {
			b.lossRounds = 0
		}
		b.roundFate, b.roundAt = phaseFate{}, now
		b.overrun()
	}
	if rs.rate > 0 && (!rs.appLimited || rs.rate > b.bw.get()) {
		b.bw.update(b.round, rs.rate)
		b.pathSampled = b.pathSampled || !rs.appLimited
	}
	if rs.rtt > 0 && (b.minRTT == 0 || rs.rtt <= b.minRTT || now.Sub(b.minAt) > minRTTWindow) {
		b.minRTT, b.minAt = rs.rtt, now
	}
	switch b.mode {
	case bbrStartup:
		if b.filled {
			b.mode, b.pacingGain, b.cwndGain = bbrDrain, 1/bbrHighGain, bbrHighGain
		}
	case bbrDrain:
		if inflight <= b.bdp() {
			b.enterProbeBW(now)
		}
	case bbrProbeBW:
		b.advanceCycle(now, inflight)
	case bbrProbeRTT:
		if b.probeRTTUntil.IsZero() && inflight <= b.cwnd() {
			b.probeRTTUntil = now.Add(probeRTTTime)
			b.probeRTTFrom = b.round
		} else if !b.probeRTTUntil.IsZero() && b.round > b.probeRTTFrom && now.After(b.probeRTTUntil) {
			b.minAt = now
			if b.filled {
				b.enterProbeBW(now)
			} else {
				b.enterStartup()
			}
		}
	}
	if b.mode != bbrProbeRTT && b.minRTT > 0 && now.Sub(b.minAt) > minRTTWindow {
		b.mode, b.pacingGain, b.cwndGain = bbrProbeRTT, 1, 1
		b.probeRTTUntil = time.Time{}
	}
}

func (b *bbr) checkStartupQueue() {
	if b.mode != bbrStartup || b.filled || b.hold || b.minRTT == 0 || b.roundMinRTT == 0 {
		return
	}
	limit := time.Duration(float64(b.minRTT)*startupQueueRTT) + 2*time.Millisecond
	if b.roundMinRTT > limit {
		b.inflatedRound++
	} else {
		b.inflatedRound = 0
	}
	switch {
	case b.inflatedRound >= startupQueueRounds:
		b.filled = true
	case b.inflatedRound > 0:
		b.pacingGain = cssGain
	default:
		b.pacingGain = bbrHighGain
	}
}

const phaseUncounted = 3

func (b *bbr) phase(appLimited bool) uint8 {
	switch {
	case appLimited:
		return 0
	case b.mode == bbrDrain:
		return 0
	case b.mode != bbrProbeBW:
		return phaseUncounted
	case b.pacingGain < 1:
		return 0
	case b.pacingGain > 1:
		return 2
	}
	return 1
}

func (b *bbr) fateOf(phase uint8, bytes int, lost bool) {
	if lost {
		b.roundFate.lost += float64(bytes)
	} else {
		b.roundFate.delivered += float64(bytes)
	}
	if phase > 2 {
		return
	}
	if lost {
		b.fate[phase].lost += float64(bytes)
	} else {
		b.fate[phase].delivered += float64(bytes)
	}
	b.foldFate()
}

func (b *bbr) foldFate() {
	const minBytes = 64 << 10
	if d := b.fate[0]; d.delivered+d.lost >= minBytes {
		ld := d.lost / (d.delivered + d.lost)
		if b.fateRuns == 0 {
			b.lossDown = ld
		} else {
			b.lossDown += (ld - b.lossDown) / 4
		}
		b.fateRuns++
		b.fate[0] = phaseFate{}
	}
	if u := b.fate[1]; u.delivered+u.lost >= minBytes {
		lu := u.lost / (u.delivered + u.lost)
		if b.cruiseRuns == 0 {
			b.lossUp = lu
		} else {
			b.lossUp += (lu - b.lossUp) / 4
		}
		b.cruiseRuns++
		b.fate[1] = phaseFate{}
	}
	b.fate[2] = phaseFate{}
	b.congested = b.cruiseRuns > 0 && b.fateRuns > 0 && b.lossUp > b.lossDown+max(0.02, b.lossDown/2)
}

func (b *bbr) overrun() {
	if b.mode != bbrStartup || b.hold || b.lossRounds < lossRoundsOver {
		return
	}
	hi, lo := max(b.lastRound, b.prevRound), min(b.lastRound, b.prevRound)
	if lo <= 0 || lo < alikeShare*hi {
		return
	}
	if hi < b.bw.get() {
		b.bw.reset(b.round, hi)
	}
	b.filled = true
}

func (b *bbr) lossFactor() float64 {
	if b.fateRuns < 1 || b.congested {
		return 1
	}
	p := min(b.lossDown, maxRandomLoss)
	return 1 / (1 - p)
}

func (b *bbr) checkFullPipe(rs rateSample) {
	if b.filled || b.hold || rs.appLimited {
		return
	}
	if b.ceiling > 0 && b.bw.get() >= crCeiling*b.ceiling {
		b.filled = true
		return
	}
	if bw := b.bw.get(); bw >= b.fullBw*1.25 {
		b.fullBw, b.fullBwRounds = bw, 0
		return
	}
	b.fullBwRounds++
	if b.fullBwRounds >= 3 {
		b.filled = true
	}
}

func (b *bbr) enterProbeBW(now time.Time) {
	b.mode, b.cwndGain = bbrProbeBW, 2
	b.cycleIdx = 2 + b.rng.Intn(6)
	b.pacingGain = probeBWGains[b.cycleIdx]
	b.cycleAt = now
}

func (b *bbr) advanceCycle(now time.Time, inflight int) {
	elapsed := now.Sub(b.cycleAt) > b.minRTT
	switch b.pacingGain {
	case 1.25:
		if !elapsed || inflight < b.bdpGain(1.25) {
			return
		}
	case 0.75:
		if !elapsed && inflight > b.bdp() {
			return
		}
	default:
		if !elapsed {
			return
		}
	}
	b.cycleIdx = (b.cycleIdx + 1) % len(probeBWGains)
	b.pacingGain = probeBWGains[b.cycleIdx]
	b.cycleAt = now
}

func (b *bbr) bdp() int { return b.bdpGain(1) }

func (b *bbr) bdpGain(g float64) int {
	bw := b.bw.get()
	if bw == 0 || b.minRTT == 0 {
		return b.initCwnd
	}
	return int(g * bw * b.minRTT.Seconds())
}

func (b *bbr) cwnd() int {
	if b.mode == bbrProbeRTT {
		return max(minCwndPackets*b.mss, b.bdpGain(0.5))
	}
	w := int(float64(b.bdpGain(b.cwndGain))*b.lossFactor()) + 3*b.mss
	if b.bw.get() == 0 || (!b.pathSampled && w < b.initCwnd) {
		w = b.initCwnd
	}
	if min := minCwndPackets * b.mss; w < min {
		w = min
	}
	return w
}

func (b *bbr) pacingRate(srtt time.Duration) float64 {
	if srtt <= 0 {
		srtt = 100 * time.Millisecond
	}
	floor := float64(minCwndPackets*b.mss) / srtt.Seconds()
	initial := b.pacingGain * float64(b.initCwnd) / srtt.Seconds()
	if bw := b.bw.get(); bw > 0 {
		if !b.filled {
			floor = max(floor, initial)
		}
		return max(b.pacingGain*bw*b.lossFactor(), floor)
	}
	return max(initial, floor)
}

type maxFilter struct {
	slots [bwRounds]struct {
		round uint64
		v     float64
		set   bool
	}
	max float64
}

func (f *maxFilter) update(round uint64, v float64) {
	s := &f.slots[round%bwRounds]
	if !s.set || s.round != round {
		s.round, s.v, s.set = round, v, true
	} else if v > s.v {
		s.v = v
	}
	f.max = 0
	for _, s := range f.slots {
		if s.set && round-s.round < bwRounds && s.v > f.max {
			f.max = s.v
		}
	}
}

func (f *maxFilter) get() float64 { return f.max }

func (f *maxFilter) reset(round uint64, v float64) {
	*f = maxFilter{}
	f.update(round, v)
}
