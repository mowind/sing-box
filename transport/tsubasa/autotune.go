package tsubasa

import (
	"context"
	"time"
)

const (
	defaultAutotuneSettle      = 4 * time.Second
	defaultAutotuneMeasure     = 12 * time.Second
	defaultAutotuneWatch       = 30 * time.Second
	defaultAutotuneWatchSample = 6 * time.Second
)

type tuneCfg struct {
	delta    float64
	fecMin   int
	obfsMode ObfsMode
}

func sweepConfigs(ctx context.Context, configs []tuneCfg, apply func(tuneCfg), measure func() int) (tuneCfg, int) {
	if len(configs) == 0 {
		return tuneCfg{}, 0
	}
	best, bestScore := configs[0], -1
	for _, cfg := range configs {
		if ctx.Err() != nil {
			break
		}
		apply(cfg)
		score := measure()
		if ctx.Err() != nil {
			break
		}
		if score > bestScore {
			best, bestScore = cfg, score
		}
	}
	return best, bestScore
}

func (c *Client) tuneSpace() []tuneCfg {
	deltas := []float64{0}
	if c.cfg.CC {
		deltas = []float64{0.5, 0.1}
	}
	fecMins := []int{0}
	if c.cfg.FEC.Enabled {
		fecMins = []int{1, 3}
	}
	modes := []ObfsMode{c.cfg.ObfsMode}
	if c.cfg.Obfs {
		switch c.cfg.ObfsMode {
		case ObfsModeQUIC, ObfsModeDTLS:
			// The chosen look is part of the configuration, not a knob: do not
			// sweep it back to the plain/TLS prefixes.
			modes = []ObfsMode{c.cfg.ObfsMode}
		default:
			modes = []ObfsMode{ObfsModePlain, ObfsModeTLS}
		}
	}
	var out []tuneCfg
	for _, d := range deltas {
		for _, f := range fecMins {
			for _, m := range modes {
				out = append(out, tuneCfg{delta: d, fecMin: f, obfsMode: m})
			}
		}
	}
	return out
}

func (c *Client) applyTune(cfg tuneCfg) {
	c.udpMu.Lock()
	l := c.udpLink
	c.udpMu.Unlock()
	if l != nil && cfg.delta > 0 {
		l.SetDelta(cfg.delta)
	}
	if cfg.fecMin > 0 {
		c.autoFecMin.Store(int64(cfg.fecMin))
	}
	if c.obf != nil {
		c.obf.SetMode(cfg.obfsMode)
	}
}

func (c *Client) scoreWindow(ctx context.Context, settle, measure time.Duration) (int, string) {
	if settle > 0 {
		timer := time.NewTimer(settle)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ""
		case <-timer.C:
		}
	}
	card := NewScorecard()
	interval := time.Second
	if measure < interval && measure > 0 {
		interval = max(measure/4, 5*time.Millisecond)
	}
	end := time.NewTimer(measure)
	defer end.Stop()
	t := time.NewTicker(interval)
	defer t.Stop()
	sample := func() {
		st := c.Status()
		var btlBw float64
		c.udpMu.Lock()
		ul := c.udpLink
		c.udpMu.Unlock()
		if ul != nil {
			btlBw = ul.BtlBw()
		}
		card.Observe(ScoreSample{
			RTT:       st.Link.LastRTT,
			MinRTT:    st.RTT,
			BtlBw:     btlBw,
			Loss:      st.Link.InboundLoss,
			Delivered: st.Link.Delivered,
			Recovered: st.Link.Recovered,
		})
	}
	for {
		select {
		case <-ctx.Done():
			return card.Score(), ScoreVerdict(card.Score())
		case <-end.C:
			sample()
			score := card.Score()
			return score, ScoreVerdict(score)
		case <-t.C:
			sample()
		}
	}
}

func (c *Client) autotuneLoop(ctx context.Context) {
	settle := c.autotuneSettle
	if settle <= 0 {
		settle = defaultAutotuneSettle
	}
	measure := c.autotuneMeasure
	if measure <= 0 {
		measure = defaultAutotuneMeasure
	}
	const dropThresh = 15
	configs := c.tuneSpace()
	if len(configs) <= 1 {
		return
	}
	retune := c.cfg.Autotune
	if retune <= 0 {
		retune = 30 * time.Minute
	}
	for {
		if c.logger != nil {
			c.logger.Info("tsubasa: autotune sweeping ", len(configs), " configs (~", (time.Duration(len(configs)) * (settle + measure)).Round(time.Second), ")")
		}
		best, score := sweepConfigs(ctx, configs, c.applyTune, func() int {
			sc, _ := c.scoreWindow(ctx, settle, measure)
			return sc
		})
		if ctx.Err() != nil {
			return
		}
		c.applyTune(best)
		c.lastScore.Store(int32(score))
		c.lastVerdict.Store(ScoreVerdict(score))
		if c.logger != nil {
			c.logger.Info("tsubasa: autotune chose delta=", best.delta, " fec_min=", best.fecMin, " obfs=", best.obfsMode.String(), " (score ", score, "/100)")
		}
		if !c.holdUntilRetune(ctx, retune, score, dropThresh) {
			return
		}
	}
}

func (c *Client) holdUntilRetune(ctx context.Context, retune time.Duration, baseScore, dropThresh int) bool {
	watchEvery := c.autotuneWatch
	if watchEvery <= 0 {
		watchEvery = defaultAutotuneWatch
	}
	watchSample := c.autotuneWatchSample
	if watchSample <= 0 {
		watchSample = defaultAutotuneWatchSample
	}
	timer := time.NewTimer(retune)
	defer timer.Stop()
	watch := time.NewTicker(watchEvery)
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-watch.C:
			cur, verdict := c.scoreWindow(ctx, 0, watchSample)
			if ctx.Err() != nil {
				return false
			}
			c.lastScore.Store(int32(cur))
			c.lastVerdict.Store(verdict)
			if cur < baseScore-dropThresh {
				if c.logger != nil {
					c.logger.Info("tsubasa: autotune score dropped ", baseScore, " -> ", cur, ", re-tuning early")
				}
				return true
			}
		}
	}
}
