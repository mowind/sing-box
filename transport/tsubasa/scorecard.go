package tsubasa

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type ScoreSample struct {
	RTT, MinRTT          time.Duration
	BtlBw, Loss          float64
	Delivered, Recovered uint64
	Window               Window
}

type ScorecardSummary struct {
	Score        int     `json:"score"`
	Verdict      string  `json:"verdict"`
	MinRTTMS     int64   `json:"min_rtt_ms"`
	P50RTTMS     int64   `json:"p50_rtt_ms"`
	P95RTTMS     int64   `json:"p95_rtt_ms"`
	JitterMS     int64   `json:"jitter_ms"`
	AvgBwBps     float64 `json:"avg_bw_bps"`
	PeakBwBps    float64 `json:"peak_bw_bps"`
	ChannelLoss  float64 `json:"channel_loss"`
	ResidualLoss float64 `json:"residual_loss"`
}

type Scorecard struct {
	start             time.Time
	n                 int
	rtts              []time.Duration
	minRTT            time.Duration
	sumBw, peakBw     float64
	sumLoss, peakLoss float64

	firstSet                       bool
	firstDelivered, firstRecovered uint64
	lastDelivered, lastRecovered   uint64
	window                         Window
}

func NewScorecard() *Scorecard { return &Scorecard{start: time.Now()} }

func (c *Scorecard) Observe(s ScoreSample) {
	c.n++
	if s.RTT > 0 {
		c.rtts = append(c.rtts, s.RTT)
	}
	if s.MinRTT > 0 && (c.minRTT == 0 || s.MinRTT < c.minRTT) {
		c.minRTT = s.MinRTT
	}
	c.sumBw += s.BtlBw
	if s.BtlBw > c.peakBw {
		c.peakBw = s.BtlBw
	}
	c.sumLoss += s.Loss
	if s.Loss > c.peakLoss {
		c.peakLoss = s.Loss
	}
	if !c.firstSet {
		c.firstDelivered, c.firstRecovered, c.firstSet = s.Delivered, s.Recovered, true
	}
	c.lastDelivered, c.lastRecovered = s.Delivered, s.Recovered
	c.window = s.Window
}

func counterDelta(last, first uint64) uint64 {
	if last < first {
		return 0
	}
	return last - first
}

func (c *Scorecard) delivered() uint64 { return counterDelta(c.lastDelivered, c.firstDelivered) }
func (c *Scorecard) recovered() uint64 { return counterDelta(c.lastRecovered, c.firstRecovered) }

func (c *Scorecard) avgLoss() float64 {
	if c.n == 0 {
		return 0
	}
	return c.sumLoss / float64(c.n)
}

func (c *Scorecard) ResidualLoss() float64 {
	masked := 0.0
	if d := c.delivered(); d > 0 {
		masked = float64(c.recovered()) / float64(d)
	}
	if r := c.avgLoss() - masked; r > 0 {
		return r
	}
	return 0
}

func (c *Scorecard) pct(p int) time.Duration {
	if len(c.rtts) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), c.rtts...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := p * len(s) / 100
	if idx >= len(s) {
		idx = len(s) - 1
	}
	return s[idx]
}

func (c *Scorecard) Score() int {
	score := 100.0
	score -= math.Min(60, c.ResidualLoss()*100*12)
	if c.minRTT > 0 {
		jitter := float64(c.pct(95)-c.minRTT) / float64(c.minRTT)
		score -= math.Min(25, jitter*100*0.5)
	}
	if score < 0 {
		score = 0
	}
	return int(score + 0.5)
}

func ScoreVerdict(s int) string {
	switch {
	case s >= 90:
		return "A — healthy"
	case s >= 75:
		return "B — good"
	case s >= 60:
		return "C — usable, room to improve"
	case s >= 40:
		return "D — degraded"
	default:
		return "F — poor"
	}
}

func (c *Scorecard) Summary() ScorecardSummary {
	avgBw := 0.0
	if c.n > 0 {
		avgBw = c.sumBw / float64(c.n)
	}
	p50 := c.pct(50)
	p95 := c.pct(95)
	var jitter time.Duration
	if c.minRTT > 0 && p95 > c.minRTT {
		jitter = p95 - c.minRTT
	}
	score := c.Score()
	return ScorecardSummary{
		Score:        score,
		Verdict:      ScoreVerdict(score),
		MinRTTMS:     c.minRTT.Milliseconds(),
		P50RTTMS:     p50.Milliseconds(),
		P95RTTMS:     p95.Milliseconds(),
		JitterMS:     jitter.Milliseconds(),
		AvgBwBps:     avgBw,
		PeakBwBps:    c.peakBw,
		ChannelLoss:  c.avgLoss(),
		ResidualLoss: c.ResidualLoss(),
	}
}

func (c *Scorecard) Render() string {
	const ms = time.Millisecond
	s := c.Summary()
	win := "none detected"
	if c.window.Hi >= c.window.Lo && c.window.Hi > 0 {
		win = fmt.Sprintf("IP-total [%d,%d] (dodged)", c.window.Lo+28, c.window.Hi+28)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "tsubasa scorecard (%s): ", time.Since(c.start).Round(time.Second))
	fmt.Fprintf(&b, "rtt min=%v p50=%v p95=%v jitter=%v | ",
		c.minRTT.Round(ms), time.Duration(s.P50RTTMS)*ms, time.Duration(s.P95RTTMS)*ms, time.Duration(s.JitterMS)*ms)
	fmt.Fprintf(&b, "bw avg=%.1f peak=%.1f Mbit/s | ", s.AvgBwBps*8/1e6, s.PeakBwBps*8/1e6)
	fmt.Fprintf(&b, "loss chan=%.2f%% residual=%.2f%% | ", s.ChannelLoss*100, s.ResidualLoss*100)
	fmt.Fprintf(&b, "window=%s | delivered=%d recovered=%d | score=%d/100 (%s)",
		win, c.delivered(), c.recovered(), s.Score, s.Verdict)
	return b.String()
}
