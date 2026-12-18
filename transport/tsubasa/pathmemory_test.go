package tsubasa

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/rstream"
)

func TestPathMemoryNarrowestMatchAndForget(t *testing.T) {
	s := &Server{}
	alice, bob := &serverKey{}, &serverKey{}
	now := time.Unix(1_000_000, 0)
	st := rstream.Stats{Filled: true, Bandwidth: 8e6, MinRTT: 200 * time.Millisecond, Loss: 0.05}
	s.rememberPath(alice, netip.MustParseAddr("203.0.113.7"), st, now)
	s.rememberPath(alice, netip.MustParseAddr("2001:db8:1:2::5"), st, now)

	for _, c := range []struct {
		key   *serverKey
		addr  string
		level int
		bw    float64
	}{
		{alice, "203.0.113.7", 0, 8e6},
		{alice, "::ffff:203.0.113.7", 0, 8e6},
		{alice, "203.0.113.99", 1, 4e6},
		{alice, "203.0.200.1", 2, 2e6},
		{alice, "198.51.100.1", -1, 0},
		{bob, "203.0.113.7", -1, 0},
		{alice, "2001:db8:1:2::5", 0, 8e6},
		{alice, "2001:db8:1:ffff::1", 1, 4e6},
		{alice, "2001:db8:ffff::1", 2, 2e6},
		{alice, "2001:db9::1", -1, 0},
	} {
		r, level := s.recallPath(c.key, netip.MustParseAddr(c.addr), now.Add(time.Minute))
		if level != c.level || (r == nil) != (c.level < 0) || (r != nil && (r.Bandwidth != c.bw || r.MinRTT != st.MinRTT)) {
			t.Fatalf("%s: level %d, %+v; want level %d, bw=%v", c.addr, level, r, c.level, c.bw)
		}
	}

	if r, _ := s.recallPath(alice, netip.MustParseAddr("203.0.113.7"), now.Add(pathMemoryLife+time.Second)); r != nil {
		t.Fatal("expired path memory should not be recalled")
	}

	s.forgetPath(alice, netip.MustParseAddr("203.0.113.99"), 1)
	if _, level := s.recallPath(alice, netip.MustParseAddr("203.0.113.50"), now); level != 2 {
		t.Fatalf("after forgetting /24: level=%d, want 2", level)
	}
	if _, level := s.recallPath(alice, netip.MustParseAddr("203.0.113.7"), now); level != 0 {
		t.Fatalf("forgetting /24 removed /32 entry: level=%d, want 0", level)
	}

	s.rememberPath(bob, netip.MustParseAddr("192.0.2.1"), rstream.Stats{Bandwidth: 1e6, MinRTT: time.Millisecond}, now)
	if r, _ := s.recallPath(bob, netip.MustParseAddr("192.0.2.1"), now); r != nil {
		t.Fatal("unfilled connection should not be remembered")
	}
}

func TestPathMemoryLossRecording(t *testing.T) {
	s := &Server{}
	k := &serverKey{}
	now := time.Unix(1_000_000, 0)
	a := netip.MustParseAddr("203.0.113.7")
	s.rememberPath(k, a, rstream.Stats{Filled: true, Bandwidth: 8e6, MinRTT: 200 * time.Millisecond, Loss: -1, PacketLoss: 0.18}, now)
	r, _ := s.recallPath(k, a, now)
	if r == nil || r.Loss != 0 || r.Seen != 0.18 {
		t.Fatalf("got %+v, want Loss=0 Seen=0.18", r)
	}
	s.rememberPath(k, a, rstream.Stats{Filled: true, Bandwidth: 8e6, MinRTT: 200 * time.Millisecond, Loss: 0.15, PacketLoss: 0.18}, now)
	r, _ = s.recallPath(k, a, now)
	if r == nil || r.Loss != 0.15 || r.Seen != 0.18 {
		t.Fatalf("got %+v, want Loss=0.15 Seen=0.18", r)
	}
}
