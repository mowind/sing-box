package tsubasa

import (
	"context"
	"time"
)

const (
	defaultAutotuneSettle  = 4 * time.Second
	defaultAutotuneMeasure = 12 * time.Second
	defaultAutotuneWatch   = 30 * time.Second
)

// tuneModes is what the tuner tries: the obfuscation's two prefixes, which the
// path may treat differently and which cost the same, the one it is set to
// first. Without obfuscation (or when using a fixed QUIC/DTLS prefix) there is
// nothing to try. Nor are the repairs asked for: they follow the loss that is
// counted, all the time (FECConfig.ask).
func (c *Client) tuneModes() []ObfsMode {
	if c.obf == nil {
		return nil
	}
	set := c.cfg.obfsMode()
	switch set {
	case ObfsModeQUIC, ObfsModeDTLS:
		// The chosen look is part of the configuration, not a knob: do not
		// sweep it back to the plain/TLS prefixes.
		return nil
	case ObfsModeTLS:
		return []ObfsMode{set, ObfsModePlain}
	default:
		return []ObfsMode{set, ObfsModeTLS}
	}
}

// fate is packets this end sent whose fate is known, and those that did not
// arrive.
type fate struct{ known, lost uint64 }

func (f fate) since(was fate) fate { return fate{f.known - was.known, f.lost - was.lost} }

// less says that f lost less than g, beyond what chance would show: what a path
// is chosen by.
func (f fate) less(g fate) bool {
	if f.known == 0 || g.known == 0 {
		return false
	}
	return LessLoss(float64(f.lost)/float64(f.known), float64(f.known), float64(g.lost)/float64(g.known), float64(g.known))
}

// sentOn is the fate of what this end has sent, on the paths the session has.
func (c *Client) sentOn() (f fate) {
	l := c.reportLink()
	if l == nil {
		return f
	}
	for _, p := range l.Paths() {
		f.known, f.lost = f.known+p.Fated, f.lost+p.Lost
	}
	return f
}

// fateFor is the fate of what goes in the next d.
func (c *Client) fateFor(ctx context.Context, d time.Duration) fate {
	was := c.sentOn()
	if d > 0 {
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	now := c.sentOn()
	if now.known < was.known || now.lost < was.lost {
		return fate{} // another session meanwhile: its counts begin again
	}
	return now.since(was)
}

// bestMode is the mode of those whose packets fared as tried says that loses
// least; the first, which is the one that is set, unless another clearly does.
func bestMode(tried []fate) int {
	best := 0
	for i, f := range tried {
		if f.less(tried[best]) {
			best = i
		}
	}
	return best
}

// autotuneLoop tries the prefixes and keeps the one that loses less on the way
// out, the only way they go; and again after the interval, or once the path
// loses clearly more than it did then.
func (c *Client) autotuneLoop(ctx context.Context) {
	settle := c.autotuneSettle
	if settle <= 0 {
		settle = defaultAutotuneSettle
	}
	measure := c.autotuneMeasure
	if measure <= 0 {
		measure = defaultAutotuneMeasure
	}
	watch := c.autotuneWatch
	if watch <= 0 {
		watch = defaultAutotuneWatch
	}
	modes := c.tuneModes()
	if modes == nil {
		return
	}
	retune := c.cfg.Autotune
	if retune <= 0 {
		retune = 30 * time.Minute
	}
	for {
		if c.logger != nil {
			c.logger.Info("tsubasa: autotune: trying ", len(modes), " prefixes (~", (time.Duration(len(modes)) * (settle + measure)).Round(time.Second), ")")
		}
		tried := make([]fate, len(modes))
		for i, m := range modes {
			c.obf.SetMode(m) // both are the same length, and the peer reads either
			c.fateFor(ctx, settle)
			tried[i] = c.fateFor(ctx, measure)
		}
		if ctx.Err() != nil {
			return
		}
		best := bestMode(tried)
		c.obf.SetMode(modes[best])
		if c.logger != nil {
			c.logger.Info("tsubasa: autotune: chose obfs=", modes[best].String(), " (", tried[best].lost, " of ", tried[best].known, " packets lost)")
		}
		for end := time.Now().Add(retune); ctx.Err() == nil && time.Now().Before(end); {
			if now := c.fateFor(ctx, min(watch, time.Until(end))); tried[best].less(now) {
				if c.logger != nil {
					c.logger.Info("tsubasa: autotune: ", now.lost, " of ", now.known, " packets lost now, trying again")
				}
				break
			}
		}
	}
}
