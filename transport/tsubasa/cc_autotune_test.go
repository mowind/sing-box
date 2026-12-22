package tsubasa

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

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
	if len(space) != 2 {
		t.Fatalf("expected 2 obfs modes, got %d", len(space))
	}

	var applied atomic.Int32
	best, bestScore := sweepConfigs(context.Background(), space, func(c tuneCfg) {
		applied.Add(1)
	}, func() int {
		if applied.Load() == 2 {
			return 95
		}
		return 70
	})
	if bestScore != 95 || best != space[1] {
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
		if len(space) != 1 {
			t.Fatalf("mode %s: expected 1 config, got %d", mode, len(space))
		}
		for _, cfg := range space {
			if cfg.obfsMode != mode {
				t.Fatalf("mode %s: autotune would switch to %s", mode, cfg.obfsMode)
			}
		}
	}
}
