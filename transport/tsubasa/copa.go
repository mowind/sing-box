package tsubasa

import "time"

const (
	copaMSS          = 1400.0
	copaCompeteFloor = 0.04
	copaMaxCwnd      = 1 << 20
)

// Copa is a delay-based, loss-insensitive congestion controller (Arun & Balakrishnan,
// NSDI '18) adapted to pace unreliable tunnel egress.
type Copa struct {
	delta     float64
	baseDelta float64
	cwnd      float64
	minCwnd   float64

	velocity float64
	dir      int
	runLen   int
	lastVel  time.Time
	held     bool

	srtt     time.Duration
	standing time.Duration
	samples  []copaSample

	compete    bool
	deltaFloor float64
	lastEmpty  time.Time
	lastDeltaT time.Time

	btlBw float64
}

type copaSample struct {
	t   time.Time
	rtt time.Duration
}

func NewCopa(delta float64) *Copa {
	if delta <= 0 {
		delta = 0.5
	}
	return &Copa{
		delta:      delta,
		baseDelta:  delta,
		deltaFloor: delta,
		cwnd:       10,
		minCwnd:    4,
		velocity:   1,
	}
}

func (c *Copa) ceiling(standing time.Duration) float64 {
	hi := float64(copaMaxCwnd)
	if c.btlBw > 0 {
		if w := c.btlBw * standing.Seconds() / copaMSS; w < hi {
			hi = w
		}
	}
	if hi < c.minCwnd {
		hi = c.minCwnd
	}
	return hi
}

func (c *Copa) SetBaseDelta(d float64) {
	if d <= 0 {
		return
	}
	c.baseDelta, c.delta = d, d
	if c.compete {
		c.deltaFloor = copaCompeteFloor
		if d < c.deltaFloor {
			c.deltaFloor = d
		}
	} else {
		c.deltaFloor = d
	}
}

func (c *Copa) SetCompetitive(on bool) {
	c.compete = on
	if on {
		c.deltaFloor = copaCompeteFloor
		if c.baseDelta < c.deltaFloor {
			c.deltaFloor = c.baseDelta
		}
	} else {
		c.deltaFloor = c.baseDelta
		c.delta = c.baseDelta
	}
}

func (c *Copa) SetBtlBw(bps float64) { c.btlBw = bps }
func (c *Copa) Cwnd() float64        { return c.cwnd }
func (c *Copa) Delta() float64       { return c.delta }

func (c *Copa) Step(rtt, minRTT time.Duration, now time.Time) {
	if rtt <= 0 || minRTT <= 0 {
		return
	}
	if c.srtt == 0 {
		c.srtt = rtt
		c.lastVel = now
	} else {
		c.srtt = (7*c.srtt + rtt) / 8
	}

	win := c.srtt / 2
	if win <= 0 {
		win = rtt
	}
	c.samples = append(c.samples, copaSample{now, rtt})
	standing := rtt
	kept := c.samples[:0]
	for _, s := range c.samples {
		if now.Sub(s.t) <= win {
			kept = append(kept, s)
			if s.rtt < standing {
				standing = s.rtt
			}
		}
	}
	c.samples = kept
	c.standing = standing

	dq := standing - minRTT

	if c.lastEmpty.IsZero() {
		c.lastEmpty, c.lastDeltaT = now, now
	}
	if dq <= minRTT/10 {
		c.lastEmpty = now
	}
	if c.compete && now.Sub(c.lastDeltaT) >= c.srtt {
		if now.Sub(c.lastEmpty) >= 5*c.srtt {
			c.delta /= 2
			if c.delta < c.deltaFloor {
				c.delta = c.deltaFloor
			}
		} else {
			c.delta = c.baseDelta
		}
		c.lastDeltaT = now
	}

	var target float64
	if dq <= 0 {
		target = 1e18
	} else {
		target = 1.0 / (c.delta * dq.Seconds())
	}
	cur := c.cwnd / standing.Seconds()
	newDir := 1
	if cur > target {
		newDir = -1
	}

	if newDir != c.dir && c.velocity > 1 {
		c.dir, c.runLen, c.velocity = newDir, 1, 1
		c.lastVel, c.held = now, false
	}

	if now.Sub(c.lastVel) >= c.srtt {
		if newDir == c.dir {
			c.runLen++
		} else {
			c.runLen, c.dir = 1, newDir
		}
		switch {
		case c.held:
			c.runLen, c.velocity = 0, 1
		case c.runLen >= 3:
			c.velocity *= 2
		default:
			c.velocity = 1
		}
		c.lastVel, c.held = now, false
	}

	c.cwnd += float64(newDir) * c.velocity / (c.delta * c.cwnd)
	if hi := c.ceiling(standing); c.cwnd > hi {
		c.cwnd, c.held = hi, true
	}
	if c.cwnd < c.minCwnd {
		c.cwnd, c.held = c.minCwnd, true
	}
}

func (c *Copa) PacingRate() float64 {
	if c.standing <= 0 {
		return copaMSS / 0.1
	}
	rate := c.cwnd * copaMSS / c.standing.Seconds()
	if c.btlBw > 0 && rate > c.btlBw {
		rate = c.btlBw
	}
	return rate
}
