package tsubasa

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/fec"
)

func TestLossDiagSnapshot(t *testing.T) {
	d := NewLossDiag()

	// Wire burst: deliver 0, drop 1..3 (burst len 3), deliver 4,5.
	d.Wire(0)
	d.Wire(4)
	d.Wire(5)
	d.Replay(true)
	d.Replay(false)

	// Fragment seen for app seq 1 without completion, seq 0 & 2 delivered.
	d.App(0)
	d.Frag(1)
	d.App(2)

	// Track FEC generation 1..3 (gen 2 never seen).
	d.GenSeen(1)
	d.GenSeen(3)
	d.Generation(fec.GenOutcome{K: 4, Sources: 3, Repairs: 1, Solved: true, Recovered: true, Age: 18 * time.Millisecond})
	d.Generation(fec.GenOutcome{K: 4, Sources: 1, Repairs: 1, Solved: false})

	d.Flush()
	s := d.Snapshot()

	if s.WireDelivered != 3 || s.WireLost != 3 {
		t.Fatalf("unexpected wire stats: delivered=%d lost=%d", s.WireDelivered, s.WireLost)
	}
	if s.WireBursts[3] != 1 {
		t.Fatalf("expected wire burst[3]=1, got %v", s.WireBursts)
	}
	if s.ReplayTooOld != 1 || s.ReplayDuplicate != 1 {
		t.Fatalf("unexpected replay counts: old=%d dup=%d", s.ReplayTooOld, s.ReplayDuplicate)
	}
	if s.AppDelivered != 2 || s.AppLost != 1 || s.AppLostSplit != 1 || s.AppLostWhole != 0 {
		t.Fatalf("unexpected app stats: %+v", s)
	}
	if s.GenTotal != 2 || s.GenRecovered != 1 || s.GenFailed != 1 || s.GenMissing != 1 {
		t.Fatalf("unexpected fec stats: %+v", s)
	}
	if s.Shortfall[2] != 1 {
		t.Fatalf("expected shortfall[2]=1, got %v", s.Shortfall)
	}
	if s.RecovAgeP50 != 18 {
		t.Fatalf("expected recov_age_p50_ms=18, got %d", s.RecovAgeP50)
	}
}
