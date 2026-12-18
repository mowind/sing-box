package tsubasa

import "time"

const (
	pacerBurstAllowance = 2 * time.Millisecond
	maxPaceWait         = 50 * time.Millisecond
)

// Pacer is a time-bounded token bucket that spaces egress datagrams at a target rate
// and sheds excess packets once wait exceeds maxWait.
type Pacer struct {
	tokens   float64
	maxBurst float64
	last     time.Time

	now   func() time.Time
	sleep func(time.Duration)
}

func NewPacer(maxBurst float64) *Pacer {
	if maxBurst <= 0 {
		maxBurst = 64 * 1024
	}
	return &Pacer{maxBurst: maxBurst, last: time.Now(), now: time.Now, sleep: time.Sleep}
}

func (p *Pacer) Pace(rate float64, n int, maxWait time.Duration) (drop bool) {
	if rate <= 0 {
		return false
	}
	now := p.now()
	p.tokens += rate * now.Sub(p.last).Seconds()
	depth := rate * pacerBurstAllowance.Seconds()
	if depth > p.maxBurst {
		depth = p.maxBurst
	}
	if p.tokens > depth {
		p.tokens = depth
	}
	p.last = now
	if p.tokens >= float64(n) {
		p.tokens -= float64(n)
		return false
	}
	wait := time.Duration((float64(n) - p.tokens) / rate * float64(time.Second))
	if wait > maxWait {
		return true
	}
	p.sleep(wait)
	now = p.now()
	p.tokens += rate*now.Sub(p.last).Seconds() - float64(n)
	p.last = now
	return false
}
