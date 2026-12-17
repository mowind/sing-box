package tsubasa

import (
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	lossMarginAbs = 0.02
	lossMarginRel = 0.25

	rttJoin = 15 * time.Millisecond
	rttStay = 25 * time.Millisecond

	deadPackets = 20
	deadAfter   = time.Second

	probeBusy = 100 * time.Millisecond
	probeIdle = 5 * time.Second
	probeDead = time.Second
	probeNew  = 10 * time.Millisecond

	joinDoubt   = 1.5
	joinSamples = 60

	busyFor   = 2 * time.Second
	evalEvery = 250 * time.Millisecond
)

type PathStat struct {
	ID     uint8
	Active bool
	Dead   bool
	Loss   float64
	Known  bool
	MinRTT time.Duration
	Sent   uint64
	Recv   uint64
}

type pathSend struct {
	open      bool
	lastProbe time.Time
	ackedSent uint64

	sent         atomic.Uint64
	lastSend     atomic.Int64
	unackedSince atomic.Int64
}

type pathSet struct {
	mu       sync.Mutex
	send     [MaxPaths]pathSend
	active   atomic.Pointer[[]uint8]
	steady   atomic.Uint32
	turn     atomic.Uint32
	multi    atomic.Bool
	heard    [MaxPaths]atomic.Bool
	lastEval time.Time
	lastData atomic.Int64
}

func (ps *pathSet) init() {
	ps.send[0].open = true
	first := []uint8{0}
	ps.active.Store(&first)
}

func (ps *pathSet) pick() uint8 {
	a := *ps.active.Load()
	if len(a) == 1 {
		return a[0]
	}
	return a[int(ps.turn.Add(1))%len(a)]
}

func (ps *pathSet) pickSteady() uint8 {
	return uint8(ps.steady.Load())
}

func (ps *pathSet) steadyLocked(cands []pathCandidate, active []uint8) {
	if isActivePath(active, uint8(ps.steady.Load())) {
		return
	}
	best, found := active[0], false
	var bc pathCandidate
	for _, c := range cands {
		if !isActivePath(active, c.id) || !c.known {
			continue
		}
		if !found || c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt) {
			best, bc, found = c.id, c, true
		}
	}
	ps.steady.Store(uint32(best))
}

func isActivePath(active []uint8, id uint8) bool {
	for _, a := range active {
		if a == id {
			return true
		}
	}
	return false
}

type pathCandidate struct {
	id    uint8
	loss  float64
	n     float64
	known bool
	rtt   time.Duration
	dead  bool
}

func (c pathCandidate) atBest() float64 {
	if c.n <= 0 {
		return c.loss
	}
	return c.loss - joinDoubt*math.Sqrt(c.loss*(1-c.loss)/c.n)
}

func choosePaths(cands []pathCandidate, current []uint8) []uint8 {
	isCurrent := func(id uint8) bool { return isActivePath(current, id) }
	var measured []pathCandidate
	for _, c := range cands {
		if c.known && !c.dead {
			measured = append(measured, c)
		}
	}
	if len(measured) == 0 {
		var keep []uint8
		for _, c := range cands {
			if !c.dead && isCurrent(c.id) {
				keep = append(keep, c.id)
			}
		}
		if len(keep) == 0 {
			for _, c := range cands {
				if !c.dead {
					return []uint8{c.id}
				}
			}
			return append([]uint8(nil), current...)
		}
		return keep
	}
	sort.Slice(measured, func(i, j int) bool {
		a, b := measured[i], measured[j]
		if a.loss != b.loss {
			return a.loss < b.loss
		}
		if a.rtt != b.rtt {
			return a.rtt < b.rtt
		}
		return a.id < b.id
	})
	best := measured[0]
	margin := lossMarginAbs
	if m := lossMarginRel * best.loss; m > margin {
		margin = m
	}
	out := []uint8{best.id}
	for _, c := range measured[1:] {
		lossLimit, rttLimit := margin, rttJoin
		if isCurrent(c.id) {
			lossLimit, rttLimit = 2*margin, rttStay
		}
		if c.atBest() <= best.loss+lossLimit && c.rtt <= best.rtt+rttLimit {
			out = append(out, c.id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (l *Link) OpenPaths(n int) {
	if n > MaxPaths {
		n = MaxPaths
	}
	l.ps.mu.Lock()
	for i := 1; i < n; i++ {
		l.ps.send[i].open = true
	}
	l.ps.mu.Unlock()
	if n > 1 {
		l.ps.multi.Store(true)
		l.acksOn.Store(true)
	}
}

func (l *Link) Multipath() bool { return l.ps.multi.Load() }

func (l *Link) pathHeard(path uint8) {
	if path == 0 || l.ps.heard[path].Load() {
		return
	}
	l.ps.mu.Lock()
	l.ps.send[path].open = true
	l.ps.mu.Unlock()
	l.ps.heard[path].Store(true)
	l.ps.multi.Store(true)
	l.acksOn.Store(true)
}

func (l *Link) pathReporting(path uint8, now time.Time) {
	l.ps.mu.Lock()
	wasDead := l.ps.deadLocked(int(path), now)
	l.ps.mu.Unlock()
	if wasDead {
		l.paths[path].est.SkipOutage()
	}
}

func (l *Link) pathAcked(path uint8, now time.Time) {
	ps := &l.ps
	s := &ps.send[path]
	ps.mu.Lock()
	s.ackedSent = s.sent.Load()
	ps.mu.Unlock()
	s.unackedSince.Store(0)
	l.evaluatePaths(now)
}

func (l *Link) evaluatePaths(now time.Time) {
	ps := &l.ps
	if !ps.multi.Load() {
		return
	}
	if now.UnixNano()-ps.lastData.Load() >= int64(busyFor) {
		return
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if now.Sub(ps.lastEval) < evalEvery {
		return
	}
	ps.lastEval = now
	current := *ps.active.Load()
	var cands []pathCandidate
	for i := range ps.send {
		if !ps.send[i].open {
			continue
		}
		c := pathCandidate{id: uint8(i), dead: ps.deadLocked(i, now), rtt: l.paths[i].est.MinRTT()}
		c.loss, c.known = l.paths[i].est.Loss()
		c.n = l.paths[i].est.LossSamples()
		c.known = c.known && c.n >= joinSamples
		cands = append(cands, c)
	}
	next := choosePaths(cands, current)
	ps.active.Store(&next)
	ps.steadyLocked(cands, next)
}

func (ps *pathSet) deadLocked(i int, now time.Time) bool {
	s := &ps.send[i]
	since := s.unackedSince.Load()
	return since != 0 && s.sent.Load()-s.ackedSent >= deadPackets && now.UnixNano()-since > int64(deadAfter)
}

func (ps *pathSet) noteSend(path uint8, now time.Time) {
	s := &ps.send[path]
	s.sent.Add(1)
	n := now.UnixNano()
	s.lastSend.Store(n)
	if s.unackedSince.Load() == 0 {
		s.unackedSince.CompareAndSwap(0, n)
	}
}

func (l *Link) activeStates() []*pathState {
	a := *l.ps.active.Load()
	out := make([]*pathState, len(a))
	for i, id := range a {
		out[i] = l.paths[id]
	}
	return out
}

func (l *Link) PathProbes() [][]byte {
	ps := &l.ps
	if !ps.multi.Load() {
		return nil
	}
	now := time.Now()
	l.evaluatePaths(now)
	busy := now.UnixNano()-ps.lastData.Load() < int64(busyFor)
	active := *ps.active.Load()
	var due []uint8
	ps.mu.Lock()
	for i := range ps.send {
		s := &ps.send[i]
		if !s.open {
			continue
		}
		every := probeIdle
		on := isActivePath(active, uint8(i))
		switch {
		case ps.deadLocked(i, now):
			every = probeDead
		case busy && !on && l.paths[i].est.LossSamples() < joinSamples:
			every = probeNew
		case busy:
			every = probeBusy
		}
		last := s.lastProbe
		if on {
			if t := time.Unix(0, s.lastSend.Load()); t.After(last) {
				last = t
			}
		}
		if now.Sub(last) >= every {
			s.lastProbe = now
			due = append(due, uint8(i))
		}
	}
	ps.mu.Unlock()
	out := make([][]byte, len(due))
	for i, p := range due {
		out[i] = l.sealOn(p, BuildKeepaliveFrame(1))
	}
	return out
}

func (l *Link) Paths() []PathStat {
	ps := &l.ps
	now := time.Now()
	active := *ps.active.Load()
	var out []PathStat
	ps.mu.Lock()
	for i := range ps.send {
		if !ps.send[i].open {
			continue
		}
		st := PathStat{ID: uint8(i), Dead: ps.deadLocked(i, now), MinRTT: l.paths[i].est.MinRTT(), Sent: ps.send[i].sent.Load()}
		st.Loss, st.Known = l.paths[i].est.Loss()
		st.Active = isActivePath(active, uint8(i))
		out = append(out, st)
	}
	ps.mu.Unlock()
	l.rmu.Lock()
	for i := range out {
		out[i].Recv = l.paths[out[i].ID].pkts
	}
	l.rmu.Unlock()
	return out
}
