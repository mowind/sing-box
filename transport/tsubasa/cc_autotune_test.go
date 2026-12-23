package tsubasa

import (
	"slices"
	"testing"
	"time"
)

func TestScorecardScoreAndRecent(t *testing.T) {
	empty := NewScorecard()
	if _, ok := empty.Score(); ok {
		t.Fatal("empty scorecard reported a score")
	}

	// 15 ms SRTT, 0 RTTVar, 0% loss -> 100 - 1 = 99.
	clean := NewScorecard()
	for i := 0; i < 5; i++ {
		clean.Observe(ScoreSample{
			Paths: []PathSample{{
				ID:        0,
				Active:    true,
				CarriesIn: true,
				SRTT:      15 * time.Millisecond,
				OutKnown:  true,
				InKnown:   true,
			}},
			Sent:      uint64(100 * (i + 1)),
			Delivered: uint64(100 * (i + 1)),
		})
	}
	score, ok := clean.Score()
	if !ok || score != 99 {
		t.Fatalf("expected clean score 99 (ok=true), got %d (ok=%v)", score, ok)
	}
	if ScoreVerdict(score) != "A — healthy" {
		t.Fatalf("unexpected clean verdict: %q", ScoreVerdict(score))
	}

	// 150 ms SRTT (-10) + 5% outbound loss (-5) -> 85.
	lossy := NewScorecard()
	lossy.Observe(ScoreSample{
		Paths: []PathSample{{
			ID:        0,
			Active:    true,
			CarriesIn: true,
			SRTT:      150 * time.Millisecond,
			LossOut:   0.05,
			OutKnown:  true,
			InKnown:   true,
		}},
	})
	score, ok = lossy.Score()
	if !ok || score != 85 {
		t.Fatalf("expected 150ms + 5%% loss score 85, got %d (ok=%v)", score, ok)
	}

	// Silent second counts as 0; RecentScore averages across observed seconds.
	var recent RecentScore
	recent.Observe(ScoreSample{Silent: true})
	if sc, ok := recent.Score(); !ok || sc != 0 {
		t.Fatalf("expected silent RecentScore 0, got %d (ok=%v)", sc, ok)
	}
}

func TestTheTunerKeepsWhatClearlyLosesLess(t *testing.T) {
	for _, c := range []struct {
		what  string
		tried []fate
		want  int
	}{
		{"the other loses less", []fate{{2000, 300}, {2000, 40}}, 1},
		{"the one that is set loses less", []fate{{2000, 40}, {2000, 300}}, 0},
		{"alike", []fate{{2000, 101}, {2000, 100}}, 0},
		{"less, on a few packets", []fate{{30, 3}, {30, 1}}, 0},
		{"nothing sent", []fate{{}, {}}, 0},
		{"nothing known of the one that is set", []fate{{}, {2000, 0}}, 0},
	} {
		if got := bestMode(c.tried); got != c.want {
			t.Errorf("%s: chose %d of %v", c.what, got, c.tried)
		}
	}
}

func TestWhatTheTunerTries(t *testing.T) {
	psk := DerivePSKCached("obfs autotune dimension test pre-shared key, long")
	if modes := (&Client{cfg: Config{PSK: psk}}).tuneModes(); modes != nil {
		t.Fatalf("no obfuscation, and %v to try", modes)
	}
	for mode, want := range map[ObfsMode][]ObfsMode{
		ObfsModePlain: {ObfsModePlain, ObfsModeTLS},
		ObfsModeTLS:   {ObfsModeTLS, ObfsModePlain},
	} {
		cfg := Config{PSK: psk, Obfs: true, ObfsMode: mode}
		c := &Client{cfg: cfg, obf: cfg.newObf()}
		if got := c.tuneModes(); !slices.Equal(got, want) {
			t.Errorf("set to %s: %v, want %v", mode, got, want)
		}
	}
}

func TestAutotuneKeepsQUICAndDTLS(t *testing.T) {
	psk := DerivePSKCached("obfs autotune quic dtls keep test")
	for _, mode := range []ObfsMode{ObfsModeQUIC, ObfsModeDTLS} {
		cfg := Config{
			PSK:      psk,
			CC:       true,
			FEC:      FECConfig{Enabled: true},
			Obfs:     true,
			ObfsMode: mode,
		}
		cli := &Client{cfg: cfg, obf: cfg.newObf()}
		if modes := cli.tuneModes(); modes != nil {
			t.Fatalf("mode %s: expected nil tuneModes, got %v", mode, modes)
		}
	}
}
