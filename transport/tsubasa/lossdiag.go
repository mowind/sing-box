package tsubasa

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
)

const diagMaxBurst = 64

type diagSeqWindow struct {
	seen    []bool
	base    uint64
	high    uint64
	retired uint64
	started bool

	delivered, lost, late, resets uint64
	bursts                        map[int]uint64
	pending                       int
}

func newDiagSeqWindow(size int) *diagSeqWindow {
	return &diagSeqWindow{seen: make([]bool, size), bursts: make(map[int]uint64)}
}

func (w *diagSeqWindow) add(seq uint64) {
	n := uint64(len(w.seen))
	if !w.started {
		w.started, w.base, w.high = true, seq, seq
	}
	switch {
	case seq < w.base:
		if seq >= w.retired && w.high-seq < n {
			w.base = seq
		} else {
			w.late++
			return
		}
	case seq > w.high+n:
		w.flush()
		w.started, w.base, w.high, w.retired = true, seq, seq, 0
		w.resets++
	case seq >= w.base+n:
		w.slide(seq - n + 1)
	}
	if seq > w.high {
		w.high = seq
	}
	if i := seq % n; !w.seen[i] {
		w.seen[i] = true
		w.delivered++
	}
}

func (w *diagSeqWindow) slide(newBase uint64) {
	if newBase <= w.base {
		return
	}
	w.retire(w.base, newBase)
	w.base = newBase
}

func (w *diagSeqWindow) retire(from, to uint64) {
	n := uint64(len(w.seen))
	if to > w.high+1 {
		to = w.high + 1
	}
	for s := from; s < to; s++ {
		i := s % n
		if w.seen[i] {
			w.seen[i] = false
			w.closeBurst()
		} else {
			w.lost++
			w.pending++
		}
	}
	if to > w.retired {
		w.retired = to
	}
}

func (w *diagSeqWindow) closeBurst() {
	if w.pending == 0 {
		return
	}
	b := w.pending
	if b > diagMaxBurst {
		b = diagMaxBurst
	}
	w.bursts[b]++
	w.pending = 0
}

func (w *diagSeqWindow) flush() {
	if !w.started {
		return
	}
	w.retire(w.base, w.high+1)
	w.closeBurst()
	w.started = false
}

// LossDiag tracks wire, residual application, replay, and FEC generation loss shapes.
type LossDiag struct {
	mu   sync.Mutex
	wire *diagSeqWindow
	app  *diagSeqWindow
	gens *diagSeqWindow

	fragSeen map[uint64]struct{}
	splitHit uint64
	wholeHit uint64

	replayOld, replayDup uint64

	genTotal, genClean, genRecovered, genFailed uint64
	genNoDim                                    uint64
	genK, genSources, genRepairs                uint64
	shortfall                                   map[int]uint64
	recovAge                                    []time.Duration
}

// NewLossDiag returns a recorder sized for path reordering depth.
func NewLossDiag() *LossDiag {
	return &LossDiag{
		wire:      newDiagSeqWindow(4096),
		app:       newDiagSeqWindow(1024),
		gens:      newDiagSeqWindow(256),
		fragSeen:  make(map[uint64]struct{}),
		shortfall: make(map[int]uint64),
	}
}

func (r *LossDiag) Wire(ctr uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.wire.add(ctr)
	r.mu.Unlock()
}

func (r *LossDiag) App(seq uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.appLocked(uint64(seq))
	r.mu.Unlock()
}

func (r *LossDiag) appLocked(seq uint64) {
	before := r.app.lost
	r.app.add(seq)
	delete(r.fragSeen, seq)
	if grew := r.app.lost - before; grew > 0 {
		for s := range r.fragSeen {
			if s < r.app.base {
				r.splitHit++
				delete(r.fragSeen, s)
				grew--
				if grew == 0 {
					break
				}
			}
		}
		r.wholeHit += grew
	}
}

func (r *LossDiag) Replay(tooOld bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if tooOld {
		r.replayOld++
	} else {
		r.replayDup++
	}
	r.mu.Unlock()
}

func (r *LossDiag) Frag(seq uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if len(r.fragSeen) < 4096 {
		r.fragSeen[uint64(seq)] = struct{}{}
	}
	r.mu.Unlock()
}

func (r *LossDiag) GenSeen(g uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.gens.add(uint64(g))
	r.mu.Unlock()
}

func (r *LossDiag) Generation(o fec.GenOutcome) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.genTotal++
	if o.K == 0 {
		r.genNoDim++
		return
	}
	r.genK += uint64(o.K)
	r.genSources += uint64(o.Sources)
	r.genRepairs += uint64(o.Repairs)
	switch {
	case o.Solved && !o.Recovered:
		r.genClean++
	case o.Solved:
		r.genRecovered++
		if o.Age > 0 && len(r.recovAge) < 100000 {
			r.recovAge = append(r.recovAge, o.Age)
		}
	default:
		r.genFailed++
		short := o.K - (o.Sources + o.Repairs)
		if short < 1 {
			short = 1
		}
		if short > diagMaxBurst {
			short = diagMaxBurst
		}
		r.shortfall[short]++
	}
}

func (r *LossDiag) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.flushLocked()
	r.mu.Unlock()
}

func (r *LossDiag) flushLocked() {
	r.wire.flush()
	r.gens.flush()
	before := r.app.lost
	r.app.flush()
	if grew := r.app.lost - before; grew > 0 {
		split := min(grew, uint64(len(r.fragSeen)))
		r.splitHit += split
		if grew > split {
			r.wholeHit += grew - split
		}
	}
}

func (r *LossDiag) NewSession() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.flushLocked()
	r.fragSeen = make(map[uint64]struct{})
	r.mu.Unlock()
}

type LossDiagSnapshot struct {
	ReplayTooOld    uint64 `json:"replay_too_old"`
	ReplayDuplicate uint64 `json:"replay_duplicate"`

	WireDelivered uint64         `json:"wire_delivered"`
	WireLost      uint64         `json:"wire_lost"`
	WireLate      uint64         `json:"wire_late"`
	WireResets    uint64         `json:"wire_resets"`
	WireBursts    map[int]uint64 `json:"wire_bursts,omitempty"`

	AppDelivered uint64         `json:"app_delivered"`
	AppLost      uint64         `json:"app_lost"`
	AppLostSplit uint64         `json:"app_lost_split"`
	AppLostWhole uint64         `json:"app_lost_whole"`
	AppBursts    map[int]uint64 `json:"app_bursts,omitempty"`

	GenTotal     uint64         `json:"gen_total"`
	GenClean     uint64         `json:"gen_clean"`
	GenRecovered uint64         `json:"gen_recovered"`
	GenFailed    uint64         `json:"gen_failed"`
	GenNoDim     uint64         `json:"gen_no_dim"`
	GenMissing   uint64         `json:"gen_missing"`
	AvgK         float64        `json:"avg_k,omitempty"`
	AvgSources   float64        `json:"avg_sources,omitempty"`
	AvgRepairs   float64        `json:"avg_repairs,omitempty"`
	Shortfall    map[int]uint64 `json:"shortfall,omitempty"`
	RecovAgeP50  int64          `json:"recov_age_p50_ms,omitempty"`
	RecovAgeP95  int64          `json:"recov_age_p95_ms,omitempty"`
	RecovAgeMax  int64          `json:"recov_age_max_ms,omitempty"`
}

func (r *LossDiag) Snapshot() LossDiagSnapshot {
	if r == nil {
		return LossDiagSnapshot{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := LossDiagSnapshot{
		ReplayTooOld:    r.replayOld,
		ReplayDuplicate: r.replayDup,
		WireDelivered:   r.wire.delivered,
		WireLost:        r.wire.lost,
		WireLate:        r.wire.late,
		WireResets:      r.wire.resets,
		WireBursts:      copyDiagHist(r.wire.bursts),
		AppDelivered:    r.app.delivered,
		AppLost:         r.app.lost,
		AppLostSplit:    r.splitHit,
		AppLostWhole:    r.wholeHit,
		AppBursts:       copyDiagHist(r.app.bursts),
		GenTotal:        r.genTotal,
		GenClean:        r.genClean,
		GenRecovered:    r.genRecovered,
		GenFailed:       r.genFailed,
		GenNoDim:        r.genNoDim,
		GenMissing:      r.gens.lost,
		AvgK:            diagAvg(r.genK, r.genTotal-r.genNoDim),
		AvgSources:      diagAvg(r.genSources, r.genTotal-r.genNoDim),
		AvgRepairs:      diagAvg(r.genRepairs, r.genTotal-r.genNoDim),
		Shortfall:       copyDiagHist(r.shortfall),
	}
	if n := len(r.recovAge); n > 0 {
		ages := append([]time.Duration(nil), r.recovAge...)
		sort.Slice(ages, func(i, j int) bool { return ages[i] < ages[j] })
		s.RecovAgeP50 = ages[n*50/100].Milliseconds()
		s.RecovAgeP95 = ages[min(n*95/100, n-1)].Milliseconds()
		s.RecovAgeMax = ages[n-1].Milliseconds()
	}
	return s
}

func diagAvg(sum, n uint64) float64 {
	if n == 0 {
		return 0
	}
	return float64(sum) / float64(n)
}

func copyDiagHist(m map[int]uint64) map[int]uint64 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[int]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (s LossDiagSnapshot) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "channel %d delivered, %d lost (%s), %d late, %d resets | bursts %s\n",
		s.WireDelivered, s.WireLost, diagPct(s.WireLost, s.WireDelivered+s.WireLost), s.WireLate, s.WireResets, diagHistLine(s.WireBursts))
	fmt.Fprintf(&b, "replay too_old=%d dup=%d | residual %d delivered, %d lost (%s) whole=%d split=%d\n",
		s.ReplayTooOld, s.ReplayDuplicate, s.AppDelivered, s.AppLost, diagPct(s.AppLost, s.AppDelivered+s.AppLost), s.AppLostWhole, s.AppLostSplit)
	if s.GenTotal > 0 {
		fmt.Fprintf(&b, "fec gens=%d clean=%d recov=%d failed=%d no_dim=%d missing=%d shortfall=[%s]",
			s.GenTotal, s.GenClean, s.GenRecovered, s.GenFailed, s.GenNoDim, s.GenMissing, diagHistLine(s.Shortfall))
	}
	return b.String()
}

func diagPct(n, total uint64) string {
	if total == 0 {
		return "0.00%"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(n)/float64(total))
}

func diagHistLine(m map[int]uint64) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		label := fmt.Sprintf("%d", k)
		if k >= diagMaxBurst {
			label = fmt.Sprintf("%d+", diagMaxBurst)
		}
		parts = append(parts, fmt.Sprintf("%s:%d", label, m[k]))
	}
	return strings.Join(parts, " ")
}
