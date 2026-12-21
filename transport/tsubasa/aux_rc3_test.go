// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tsubasa

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// Tests ported from upstream rc.3 relay/maxrate_test.go, warn_test.go,
// jitter_test.go, syntoken_test.go and probeorder_test.go, with the stream
// tests that need the upstream Server and Client left out.

func TestParseRate(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "0": 0, "none": 0, "100M": 100e6, "1.5G": 1.5e9, "800k": 800e3, " 30m ": 30e6} {
		if got, err := ParseRate(in); err != nil || got != want {
			t.Errorf("ParseRate(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"100", "M", "-5M", "100Mb", "1e400M", "inf M"} {
		if _, err := ParseRate(in); err == nil {
			t.Errorf("ParseRate(%q) took it", in)
		}
	}
	if _, err := ParseRate("100"); err == nil || err.Error() != `rate "100": want a number and k, M or G (bits a second), as 100M` {
		t.Errorf("ParseRate(\"100\") error = %v, want the upstream text", err)
	}
}

// take puts each datagram on the line after the previous one, its IP and UDP
// headers included; a line idle long enough starts from now.
func TestRateLineTakesItsTimePerDatagram(t *testing.T) {
	line := &rateLine{rate: 125000} // 1 Mbit/s in bytes
	first := line.take(1000)
	second := line.take(1000)
	want := time.Duration(float64(1000+ipUDPHeader) / 125000 * float64(time.Second))
	if gap := second.Sub(first); gap != want {
		t.Fatalf("two datagrams on a 1 Mbit/s line were %v apart, want %v", gap, want)
	}
	if wait := time.Until(first); wait <= 0 || wait > want+time.Second/100 {
		t.Fatalf("the first datagram is through in %v, want about %v", wait, want)
	}
	// An idle line does not bank credit: the next datagram starts from now.
	line.next = time.Now().Add(-time.Hour)
	now := time.Now()
	if got := line.take(1); got.Before(now.Add(-time.Second)) || got.After(now.Add(time.Second)) {
		t.Fatalf("a datagram after a long idle is through at %v, want about now (%v)", got, now)
	}
}

func TestObfsWarning(t *testing.T) {
	for _, tc := range []struct {
		obfs bool
		addr string
		warn bool
	}{
		{false, ":15300", true},            // every interface
		{false, "0.0.0.0:443", true},       // every interface
		{false, "[::]:443", true},          // every interface
		{false, "203.0.113.7:39300", true}, // a server out there
		{false, "exit.example.net:443", true},
		{false, "127.0.0.1:15300", false}, // this machine only
		{false, "[::1]:15300", false},
		{false, "localhost:15300", false},
		{true, ":15300", false}, // obfuscated
		{true, "203.0.113.7:39300", false},
	} {
		if got := ObfsWarning(tc.obfs, tc.addr) != ""; got != tc.warn {
			t.Errorf("ObfsWarning(%v, %q) warns %v, want %v", tc.obfs, tc.addr, got, tc.warn)
		}
	}
}

// A client is warned when its fake-TCP flows would open with bytes that look
// random, and only then.
func TestFakeTCPWarningIsForFlowsThatOpenRandom(t *testing.T) {
	for _, c := range []struct {
		transport string
		obfs      bool
		prefix    string
		look      string
		addr      string
		warn      bool
	}{
		{"faketcp", true, "none", "", "192.0.2.1:443", true},
		{"auto", true, "", "", "192.0.2.1:443", true},
		{"faketcp", true, "tls", "", "192.0.2.1:443", false},
		{"faketcp", true, "quic", "", "192.0.2.1:443", true},
		{"faketcp", true, "dtls", "", "192.0.2.1:443", true},
		{"faketcp", true, "none", "quic", "192.0.2.1:443", false},
		{"faketcp", false, "none", "", "192.0.2.1:443", false}, // the obfuscation's warning is the one
		{"udp", true, "none", "", "192.0.2.1:443", false},
		{"faketcp", true, "none", "", "127.0.0.1:443", false},
	} {
		if w := FakeTCPWarning(c.transport, c.obfs, c.prefix, c.look, c.addr); (w != "") != c.warn {
			t.Errorf("%+v: warned %q", c, w)
		}
	}
}

// Every jittered interval stays within jitterSpread of the nominal one, they
// are not all one value, and they average to about the nominal interval.
func TestJitteredStaysNearAndVaries(t *testing.T) {
	const d = 15 * time.Second
	lo := time.Duration(float64(d) * (1 - jitterSpread))
	hi := time.Duration(float64(d) * (1 + jitterSpread))
	seen := map[time.Duration]bool{}
	var sum time.Duration
	const n = 2000
	for i := 0; i < n; i++ {
		j := jittered(d)
		if j < lo || j > hi {
			t.Fatalf("jittered(%v) = %v, outside [%v, %v]", d, j, lo, hi)
		}
		seen[j] = true
		sum += j
	}
	if len(seen) < n/2 {
		t.Fatalf("%d draws gave only %d distinct intervals", n, len(seen))
	}
	// The mean of 2000 uniform draws over ±4.5 s is within 0.3 s of 15 s with a
	// probability far beyond any test's needs (its standard error is about 0.06 s).
	if mean := sum / n; mean < d-300*time.Millisecond || mean > d+300*time.Millisecond {
		t.Fatalf("mean interval %v, want about %v", mean, d)
	}
	if jittered(0) != 0 || jittered(-time.Second) != -time.Second {
		t.Fatal("a zero or negative interval must pass through unchanged")
	}
}

// Every probe asked for is sent, as many times as asked, and the order is not
// the staircase the request lists them in.
func TestProbeSizesSendsEachAsAskedInNoFixedOrder(t *testing.T) {
	specs := []ProbeSpec{{Size: 64, Count: 3}, {Size: 128, Count: 3}, {Size: 256, Count: 3}, {Size: 512, Count: 3}, {Size: 1400, Count: 3}}
	var stair []int
	for _, sp := range specs {
		for i := 0; i < int(sp.Count); i++ {
			stair = append(stair, int(sp.Size))
		}
	}
	orders := map[string]bool{}
	for n := 0; n < 50; n++ {
		got := probeSizes(specs)
		sorted := slices.Clone(got)
		slices.Sort(sorted)
		if !slices.Equal(sorted, stair) {
			t.Fatalf("sent %v, want each of %v as many times as asked", got, stair)
		}
		orders[string(fmtInts(got))] = true
	}
	// 15 probes have 15!/(3!^5) orders; 50 draws all coming out the same, or
	// all as the staircase, means they are not drawn.
	if len(orders) < 40 || orders[string(fmtInts(stair))] && len(orders) == 1 {
		t.Fatalf("50 requests were answered in %d orders", len(orders))
	}
}

func fmtInts(v []int) []byte {
	var b []byte
	for _, x := range v {
		b = append(b, byte(x>>8), byte(x))
	}
	return b
}

// A client with a look under TCP headers opens its flows with a token a
// server of its PSK takes, within the clocks' allowance and not past it; a
// token is taken once, from one address; other numbers are strangers'.
func TestASYNWithATokenIsAClientsAndNoOtherIs(t *testing.T) {
	psk, other := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32)
	cfg := Config{PSK: psk, Look: "quic", Transport: "faketcp"}
	now := time.Unix(1_800_000_000, 0)
	gate := newSynGate([][]byte{other, psk})
	from := netip.MustParseAddrPort("192.0.2.7:51000")
	for _, skew := range []time.Duration{0, -2 * time.Minute, 2 * time.Minute} {
		if isn := cfg.synISN(now.Add(skew)); !gate.admit(isn, from, now) {
			t.Fatalf("a client's SYN made %v from the server's clock was refused", skew)
		}
	}
	for _, skew := range []time.Duration{-4 * time.Minute, 4 * time.Minute} {
		if isn := cfg.synISN(now.Add(skew)); gate.admit(isn, from, now) {
			t.Fatalf("a SYN made %v from the server's clock was taken", skew)
		}
	}
	isn := cfg.synISN(now)
	if !gate.admit(isn, from, now) || !gate.admit(isn, from, now.Add(time.Second)) {
		t.Fatal("a client's SYN sent again from its address was refused")
	}
	if gate.admit(isn, netip.MustParseAddrPort("198.51.100.3:40000"), now.Add(2*time.Second)) {
		t.Fatal("a client's SYN replayed from another address was taken")
	}
	if !newSynGate([][]byte{psk}).admit(cfg.synISN(now), netip.MustParseAddrPort("198.51.100.3:40000"), now) {
		t.Fatal("another client of the same PSK was refused")
	}
	taken := 0
	for i := uint32(0); i < 2000; i++ { // numbers spread over the space, as a stack's are
		if gate.admit(i*2654435761, netip.AddrPortFrom(from.Addr(), uint16(1000+i)), now) {
			taken++
		}
	}
	if taken > 2 { // a third of one is due: two keys, five minutes, one in 65 536 each
		t.Fatalf("%d of 2000 numbers not made as tokens were taken for them", taken)
	}
	if plain := (Config{PSK: psk, Transport: "faketcp"}); plain.synISN(now) == plain.synISN(now) {
		t.Fatal("without a look a flow's number is not drawn")
	}
	if newSynGate([][]byte{other}).admit(cfg.synISN(now), from, now) {
		t.Fatal("a token under another PSK was taken")
	}
}
