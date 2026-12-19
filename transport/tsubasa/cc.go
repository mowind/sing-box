package tsubasa

import (
	"math"
	"sync"
	"time"
)

const (
	lossTau        = 15 * time.Second
	sendRing       = 1 << 14
	minLossPackets = 50
)

// Marks is how many moments an Estimator counts its loss from (Mark,
// LossSince).
const Marks = 16

type Estimator struct {
	mu sync.Mutex

	sent []sendInfo

	minRTT    time.Duration
	minRTTAt  time.Time
	rttWindow time.Duration
	lastRTT   time.Duration

	btlBw    float64
	btlBwAt  time.Time
	bwWindow time.Duration

	epoch time.Time

	owd   windowedMin
	queue time.Duration

	last     AckSample
	haveLast bool

	// Loss: packets sent and packets the receiver counted, each decayed with the
	// same time constant so that the ratio follows the path.
	lossSent, lossRecv float64
	lossCounted        float64 // packets the loss was ever measured on, not aged: since Reset
	lossAt             time.Time
	// The same sums counted from each of Marks moments (Mark): what the path
	// has lost since something else began, aged as the sums above are.
	since [Marks]struct{ sent, recv float64 }
}

type AckSample struct {
	Ctr     uint64
	Number  uint64
	Packets uint64
	Bytes   uint64
	RecvAt  time.Duration
	Hold    time.Duration
}

// Ack is the upstream spelling of AckSample.
type Ack = AckSample

type Sample struct {
	RTT   time.Duration
	Queue time.Duration
}

type windowedMin struct {
	window    time.Duration
	cur, prev time.Duration
	curAt     time.Time
	haveCur   bool
	havePrev  bool
}

func (w *windowedMin) add(v time.Duration, now time.Time) time.Duration {
	if !w.haveCur {
		w.cur, w.curAt, w.haveCur = v, now, true
	} else if now.Sub(w.curAt) > w.window {
		w.prev, w.havePrev = w.cur, true
		w.cur, w.curAt = v, now
	} else if v < w.cur {
		w.cur = v
	}
	if w.havePrev && w.prev < w.cur {
		return w.prev
	}
	return w.cur
}

// min is the minimum as add last left it; ok is false before any sample.
func (w *windowedMin) min() (v time.Duration, ok bool) {
	if !w.haveCur {
		return 0, false
	}
	if w.havePrev && w.prev < w.cur {
		return w.prev, true
	}
	return w.cur, true
}

type sendInfo struct {
	ctr   uint64
	at    time.Duration
	bytes int32
	set   bool
}

// New returns an Estimator with 10-second min/max windows.
func New() *Estimator {
	return &Estimator{
		rttWindow: 10 * time.Second,
		bwWindow:  10 * time.Second,
		owd:       windowedMin{window: 10 * time.Second},
	}
}

// NewAt is New with the sender's clock zero given. The estimators of the paths
// of one session, made with one zero, measure one-way delays that can be
// compared with each other (Out).
func NewAt(epoch time.Time) *Estimator {
	e := New()
	e.epoch = epoch
	return e
}

// NewEstimator is kept for existing local callers and delegates to NewAt with
// the current time.
func NewEstimator() *Estimator {
	return NewAt(time.Now())
}

func (e *Estimator) OnSend(ctr uint64, bytes int, now time.Time) {
	e.mu.Lock()
	if e.epoch.IsZero() {
		e.epoch = now
	}
	if e.sent == nil {
		e.sent = make([]sendInfo, sendRing)
	}
	e.sent[ctr%sendRing] = sendInfo{ctr: ctr, at: now.Sub(e.epoch), bytes: int32(bytes), set: true}
	e.mu.Unlock()
}

func (e *Estimator) sentAt(ctr uint64) *sendInfo {
	if e.sent == nil {
		return nil
	}
	if si := &e.sent[ctr%sendRing]; si.set && si.ctr == ctr {
		return si
	}
	return nil
}

func (e *Estimator) OnAck(a AckSample, now time.Time) Sample {
	e.mu.Lock()
	defer e.mu.Unlock()

	var sample Sample
	if si := e.sentAt(a.Ctr); si != nil {
		if elapsed := now.Sub(e.epoch) - si.at; elapsed >= 0 {
			rtt := max(elapsed-a.Hold, time.Microsecond)
			sample.RTT = rtt
			e.lastRTT = rtt
			if e.minRTT == 0 || rtt < e.minRTT || now.Sub(e.minRTTAt) > e.rttWindow {
				e.minRTT, e.minRTTAt = rtt, now
			}
			owd := a.RecvAt - si.at
			sample.Queue = owd - e.owd.add(owd, now)
			e.queue = sample.Queue
		}
		si.set = false
	}

	if e.haveLast && (a.Bytes < e.last.Bytes || a.Packets < e.last.Packets || a.Number < e.last.Number) {
		return sample
	}
	if e.haveLast {
		dt := (a.RecvAt - e.last.RecvAt).Seconds()
		db := float64(a.Bytes - e.last.Bytes)
		if dt > 0 && db > 0 {
			if rate := db / dt; rate > e.btlBw || now.Sub(e.btlBwAt) > e.bwWindow {
				e.btlBw, e.btlBwAt = rate, now
			}
		}
		if sent := a.Number - e.last.Number; sent > 0 {
			e.decayLoss(now)
			e.lossSent += float64(sent)
			e.lossCounted += float64(sent)
			e.lossRecv += float64(a.Packets - e.last.Packets)
			for i := range e.since {
				e.since[i].sent += float64(sent)
				e.since[i].recv += float64(a.Packets - e.last.Packets)
			}
		}
	} else {
		e.decayLoss(now)
	}
	e.last, e.haveLast = a, true
	return sample
}

func (e *Estimator) Loss() (loss float64, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lossSent < minLossPackets {
		return 0, false
	}
	return math.Min(1, math.Max(0, 1-e.lossRecv/e.lossSent)), true
}

func (e *Estimator) decayLoss(now time.Time) {
	if !e.lossAt.IsZero() {
		decay := math.Exp(-now.Sub(e.lossAt).Seconds() / lossTau.Seconds())
		e.lossSent *= decay
		e.lossRecv *= decay
		for i := range e.since {
			e.since[i].sent *= decay
			e.since[i].recv *= decay
		}
	}
	e.lossAt = now
}

// Mark begins the i-th count again: LossSince(i) is from now on the loss of
// what is sent after this moment.
func (e *Estimator) Mark(i int) {
	e.mu.Lock()
	e.since[i].sent, e.since[i].recv = 0, 0
	e.mu.Unlock()
}

// LossSince is the path's loss since Mark(i), aged as Loss is, and how many
// packets it rests on: for comparing two paths over the same time, the time
// since the younger of them began.
func (e *Estimator) LossSince(i int) (loss, n float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.since[i]
	if s.sent <= 0 {
		return 0, 0
	}
	return math.Min(1, math.Max(0, 1-s.recv/s.sent)), s.sent
}

func (e *Estimator) SkipOutage() {
	e.mu.Lock()
	e.haveLast = false
	e.mu.Unlock()
}

// Out is the shortest delay on the way to the peer in the last window or two,
// plus the constant by which the two ends' clocks differ: comparable between
// the paths of one session whose estimators were made with one zero (NewAt).
// ok is false before a report.
func (e *Estimator) Out() (d time.Duration, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.owd.min()
}

// Reset forgets all that was measured, for a path whose flow has been
// exchanged for another: the sends it remembers and its clock's zero stay.
func (e *Estimator) Reset() {
	e.mu.Lock()
	e.minRTT, e.lastRTT, e.btlBw, e.queue = 0, 0, 0, 0
	e.owd = windowedMin{window: e.owd.window}
	e.lossSent, e.lossRecv, e.lossCounted, e.haveLast = 0, 0, 0, false
	e.since = [Marks]struct{ sent, recv float64 }{}
	e.mu.Unlock()
}

// LossCounted is how many packets the loss has been measured on since the
// path was made or Reset, with no ageing.
func (e *Estimator) LossCounted() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lossCounted
}

// Tally is the loss of packets counted at one end both ways -- how many the
// other end had sent by the newest to arrive, and how many arrived -- over
// about the last lossTau: the figure Estimator.Loss has from reports, for the
// end that makes the reports.
type Tally struct {
	sent, recv         float64
	counted            float64 // packets ever counted, not aged
	at                 time.Time
	lastSent, lastRecv uint64
	have               bool
}

// Add takes the totals as they are now.
func (t *Tally) Add(sent, recv uint64, now time.Time) {
	if !t.at.IsZero() {
		decay := math.Exp(-now.Sub(t.at).Seconds() / lossTau.Seconds())
		t.sent *= decay
		t.recv *= decay
	}
	t.at = now
	if t.have && sent >= t.lastSent && recv >= t.lastRecv {
		t.sent += float64(sent - t.lastSent)
		t.recv += float64(recv - t.lastRecv)
		t.counted += float64(sent - t.lastSent)
	}
	t.lastSent, t.lastRecv, t.have = sent, recv, true
}

// Loss is the fraction that did not arrive, and how many packets that rests
// on; ok is false until there are enough to say.
func (t *Tally) Loss() (loss, n float64, ok bool) {
	if t.sent < minLossPackets {
		return 0, t.sent, false
	}
	return math.Min(1, math.Max(0, 1-t.recv/t.sent)), t.sent, true
}

// Counted is how many packets have been counted since the Tally was made or
// Reset, with no ageing.
func (t *Tally) Counted() float64 { return t.counted }

// Reset forgets what was counted.
func (t *Tally) Reset() { *t = Tally{} }

// ResetLoss forgets the loss measured so far.
func (e *Estimator) ResetLoss() {
	e.mu.Lock()
	e.lossSent, e.lossRecv, e.haveLast = 0, 0, false
	e.mu.Unlock()
}

func (e *Estimator) LossSamples() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lossSent
}

func (e *Estimator) MinRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.minRTT
}

func (e *Estimator) LastRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastRTT
}

func (e *Estimator) BtlBw() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.btlBw
}

// Queue is the last sample's queueing delay on the way to the peer.
func (e *Estimator) Queue() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.queue
}

// BDP returns the bandwidth-delay product in bytes -- the natural in-flight
// target a pacer aims for.
func (e *Estimator) BDP() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.btlBw * e.minRTT.Seconds()
}
