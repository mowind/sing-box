package tsubasa

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestCopaDelayQueueAndCompetitiveMode(t *testing.T) {
	c := NewCopa(0.5)
	minRTT := 20 * time.Millisecond
	now := time.Unix(1000, 0)

	// No queueing delay -> cwnd grows.
	initCwnd := c.Cwnd()
	for i := 0; i < 8; i++ {
		now = now.Add(minRTT)
		c.Step(minRTT, minRTT, now)
	}
	if c.Cwnd() <= initCwnd {
		t.Fatalf("expected cwnd growth with zero queue, init=%v got=%v", initCwnd, c.Cwnd())
	}

	// Persistent heavy queueing delay -> cwnd shrinks and competitive mode halves delta after 5 RTTs.
	c.SetCompetitive(true)
	peakCwnd := c.Cwnd()
	for i := 0; i < 12; i++ {
		now = now.Add(40 * time.Millisecond)
		c.Step(60*time.Millisecond, minRTT, now)
	}
	if c.Cwnd() >= peakCwnd {
		t.Fatalf("expected cwnd shrink under heavy queue, peak=%v got=%v", peakCwnd, c.Cwnd())
	}
	if c.Delta() >= 0.5 {
		t.Fatalf("expected competitive mode to lower delta below 0.5, got %v", c.Delta())
	}

	// Drain queue -> delta restores to baseDelta.
	for i := 0; i < 4; i++ {
		now = now.Add(minRTT)
		c.Step(minRTT, minRTT, now)
	}
	if c.Delta() != 0.5 {
		t.Fatalf("expected delta to restore to 0.5 after queue drain, got %v", c.Delta())
	}

	// PacingRate respects bottleneck ceiling.
	c.SetBtlBw(500_000)
	if rate := c.PacingRate(); rate > 500_000 {
		t.Fatalf("expected pacing rate capped at 500000 B/s, got %v", rate)
	}
}

func TestPacerBurstAndShed(t *testing.T) {
	now := time.Unix(1000, 0)
	var slept time.Duration
	p := &Pacer{
		maxBurst: 64 * 1024,
		last:     now,
		now:      func() time.Time { return now },
		sleep: func(d time.Duration) {
			slept += d
			now = now.Add(d + time.Millisecond) // simulate 1ms runtime overrun
		},
	}

	// rate <= 0 admits immediately.
	if p.Pace(0, 1400, 10*time.Millisecond) {
		t.Fatal("rate<=0 must not drop")
	}

	// First packet at 100 KB/s (1400B -> 14ms) fits within maxWait=50ms.
	if p.Pace(100_000, 1400, 50*time.Millisecond) {
		t.Fatal("expected packet within maxWait to be admitted")
	}
	if slept == 0 {
		t.Fatal("expected pacer to sleep")
	}

	// Huge packet / slow rate exceeding maxWait is shed immediately.
	if !p.Pace(10_000, 1400, 20*time.Millisecond) {
		t.Fatal("expected slow-rate packet exceeding maxWait to be shed")
	}
}

func TestScorecardPenaltiesAndVerdict(t *testing.T) {
	clean := NewScorecard()
	for i := 0; i < 5; i++ {
		clean.Observe(ScoreSample{
			RTT:       20 * time.Millisecond,
			MinRTT:    20 * time.Millisecond,
			BtlBw:     10_000_000,
			Loss:      0,
			Delivered: uint64(100 * (i + 1)),
			Recovered: 0,
		})
	}
	if clean.Score() != 100 {
		t.Fatalf("expected clean score 100, got %d", clean.Score())
	}
	if ScoreVerdict(clean.Score()) != "A — healthy" {
		t.Fatalf("unexpected clean verdict: %q", ScoreVerdict(clean.Score()))
	}

	// 5% unrecovered loss -> -60 penalty.
	lossy := NewScorecard()
	lossy.Observe(ScoreSample{
		RTT:       50 * time.Millisecond,
		MinRTT:    50 * time.Millisecond,
		Loss:      0.05,
		Delivered: 1000,
		Recovered: 0,
	})
	if lossy.Score() != 40 {
		t.Fatalf("expected 5%% loss score 40, got %d", lossy.Score())
	}
}

func TestSweepConfigsAndAutotuneSpace(t *testing.T) {
	cli := &Client{
		cfg: Config{
			CC:   true,
			FEC:  FECConfig{Enabled: true},
			Obfs: true,
		},
	}
	space := cli.tuneSpace()
	if len(space) != 8 {
		t.Fatalf("expected 2*2*2=8 configs, got %d", len(space))
	}

	var applied atomic.Int32
	best, bestScore := sweepConfigs(context.Background(), space, func(c tuneCfg) {
		applied.Add(1)
	}, func() int {
		if applied.Load() == 5 {
			return 95
		}
		return 70
	})
	if bestScore != 95 || best != space[4] {
		t.Fatalf("expected config[4] with score 95, got %+v score %d", best, bestScore)
	}
}

func TestAutotuneKeepsQUICAndDTLS(t *testing.T) {
	for _, mode := range []ObfsMode{ObfsModeQUIC, ObfsModeDTLS} {
		cli := &Client{
			cfg: Config{
				CC:       true,
				FEC:      FECConfig{Enabled: true},
				Obfs:     true,
				ObfsMode: mode,
			},
		}
		space := cli.tuneSpace()
		if len(space) != 4 {
			t.Fatalf("mode %s: expected 2*2*1=4 configs, got %d", mode, len(space))
		}
		for _, cfg := range space {
			if cfg.obfsMode != mode {
				t.Fatalf("mode %s: autotune would switch to %s", mode, cfg.obfsMode)
			}
		}
	}
}
