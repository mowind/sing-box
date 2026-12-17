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

	lossSent, lossRecv float64
	lossAt             time.Time
}

type AckSample struct {
	Ctr     uint64
	Number  uint64
	Packets uint64
	Bytes   uint64
	RecvAt  time.Duration
	Hold    time.Duration
}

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

type sendInfo struct {
	ctr   uint64
	at    time.Duration
	bytes int32
	set   bool
}

func NewEstimator() *Estimator {
	return &Estimator{
		rttWindow: 10 * time.Second,
		bwWindow:  10 * time.Second,
		owd:       windowedMin{window: 10 * time.Second},
	}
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
			e.lossRecv += float64(a.Packets - e.last.Packets)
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
	}
	e.lossAt = now
}

func (e *Estimator) SkipOutage() {
	e.mu.Lock()
	e.haveLast = false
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
