package rstream

import "time"

type Resume struct {
	Bandwidth float64
	MinRTT    time.Duration
	Loss      float64
	Seen      float64
}

type crState uint8

const (
	crOff crState = iota
	crRecon
	crUnvalidated
	crValidating
	crDone
)

type careful struct {
	state    crState
	hint     Resume
	until    time.Time
	lastPN   uint64
	sent     float64
	fate     phaseFate
	maxRTT   time.Duration
	outcome  string
	jumpedAt time.Time
}

const (
	crRTTLow       = 0.5
	crRTTHigh      = 2.0
	crQueueRTT     = 1.5
	crExcessLoss   = 0.05
	crPhase        = 4
	crRetreatShare = 0.5
	crCeiling      = 0.9
)

func (c *Conn) crStart(r *Resume) {
	if r == nil {
		return
	}
	if r.Seen > 0 || r.Loss > 0 {
		c.tailRemembered(max(r.Seen, r.Loss))
	}
	if r.Bandwidth <= 0 || r.MinRTT <= 0 {
		return
	}
	c.cr = careful{state: crRecon, hint: *r, outcome: "waiting"}
}

func (c *Conn) crCheck(now time.Time) {
	cr := &c.cr
	switch cr.state {
	case crRecon:
		if c.minRTT == 0 || c.backlog <= uint64(c.cc.initCwnd) {
			return
		}
		lo := time.Duration(float64(cr.hint.MinRTT) * crRTTLow)
		hi := time.Duration(float64(cr.hint.MinRTT) * crRTTHigh)
		if c.minRTT < lo || c.minRTT > hi {
			cr.state, cr.outcome = crDone, "not used: the round trip differs"
			return
		}
		c.cc.jump(cr.hint, c.minRTT)
		cr.state, cr.until, cr.jumpedAt, cr.outcome = crUnvalidated, now.Add(c.minRTT), now, "jumped"
	case crUnvalidated:
		if !now.Before(cr.until) {
			cr.state, cr.lastPN = crValidating, c.pn
		}
	}
}

func (c *Conn) crPhaseNow(limited bool) uint8 {
	if c.cr.state == crUnvalidated {
		return crPhase
	}
	return c.cc.phase(limited)
}

func (c *Conn) crFate(p *sentPacket, lost bool) {
	cr := &c.cr
	if p.phase != crPhase {
		return
	}
	if lost {
		cr.fate.lost += float64(p.size)
	} else {
		cr.fate.delivered += float64(p.size)
	}
	if cr.state != crValidating || cr.fate.lost+cr.fate.delivered < cr.sent {
		return
	}
	loss := cr.fate.lost / (cr.fate.lost + cr.fate.delivered)
	queue := c.minRTT > 0 && cr.maxRTT > time.Duration(float64(c.minRTT)*crQueueRTT)+10*time.Millisecond
	usual := max(cr.hint.Loss, cr.hint.Seen)
	if loss > usual+max(crExcessLoss, usual/2) || queue {
		c.cc.retreat(crRetreatShare * cr.fate.delivered / max(cr.until.Sub(cr.jumpedAt), c.minRTT).Seconds())
		cr.outcome = "retreated"
	} else {
		c.cc.resumeStartup(cr.hint.Bandwidth)
		cr.outcome = "validated"
	}
	cr.state = crDone
}

func (c *Conn) crRTT(rtt time.Duration) {
	if c.cr.state == crUnvalidated || c.cr.state == crValidating {
		c.cr.maxRTT = max(c.cr.maxRTT, rtt)
	}
}

func (b *bbr) jump(r Resume, rtt time.Duration) {
	b.bw.update(b.round, crRetreatShare*r.Bandwidth)
	if b.minRTT == 0 || rtt < b.minRTT {
		b.minRTT = rtt
	}
	if r.Loss > 0 && b.fateRuns == 0 {
		b.lossDown, b.fateRuns = min(r.Loss, maxRandomLoss), 1
	}
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, 1, 2
	b.hold = true
}

func (b *bbr) resumeStartup(ceiling float64) {
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, bbrHighGain, bbrHighGain
	b.fullBw, b.fullBwRounds, b.inflatedRound, b.hold = 0, 0, 0, false
	b.ceiling = ceiling
}

func (b *bbr) retreat(rate float64) {
	b.bw = maxFilter{}
	if rate > 0 {
		b.bw.update(b.round, rate)
	}
	b.enterStartup()
	b.fullBw, b.fullBwRounds, b.inflatedRound, b.filled, b.hold = 0, 0, 0, false, false
	b.ceiling = 0
}
