// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tsubasa

import (
	"testing"
	"time"
)

// Tests ported from upstream rc.3 relay/calm_test.go, with the two tests that
// need the upstream Server and Client rewritten over a plain Link pair.

// A path that loses nothing is at rest after 3/target packets and not before;
// one packet missing ends the rest at once and doubles what the next takes; a
// long rest undisturbed brings that back down.
func TestAPathRestsAfterEnoughCleanPacketsAndIsSlowerToAfterAWrongGuess(t *testing.T) {
	const target = 1e-3
	var c calm
	var got, of uint64
	clean := func(n uint64) bool {
		got, of = got+n, of+n
		return c.look(got, of, 0, time.Time{}, 0, target) == calmRest
	}
	lose := func() bool { of++; return c.look(got, of, 0, time.Time{}, 0, target) == calmRest }

	if clean(2900) {
		t.Fatal("at rest after 2900 clean packets: 3000 put the loss under one in a thousand")
	}
	if !clean(200) {
		t.Fatal("not at rest after 3100 clean packets")
	}
	if lose() {
		t.Fatal("still at rest with a packet missing")
	}
	if clean(3100) {
		t.Fatal("at rest again as soon as the first time, after a rest that loss ended")
	}
	if !clean(3000) {
		t.Fatal("not at rest after twice the clean packets")
	}
	// Wrong again and again: the count doubles up to its most, and no further.
	for i := 0; i < 10; i++ {
		lose()
		for !clean(1000) {
		}
	}
	if want := uint64(calmMost * 3001); c.bare != want {
		t.Fatalf("after ten wrong guesses a rest takes %d clean packets, want %d", c.bare, want)
	}
	// Left undisturbed, it halves back to the first count.
	for i := 0; i < 400 && c.bare > 3001; i++ {
		clean(100000)
	}
	if c.bare != 3001 || c.level != calmRest {
		t.Fatalf("after a long rest it takes %d clean packets, and the path has earned %d", c.bare, c.level)
	}
	// Loss while not at rest costs nothing more: it was no guess.
	lose()
	bare := c.bare
	lose()
	lose()
	if c.bare != bare {
		t.Fatalf("losses while not at rest raised the count from %d to %d", bare, c.bare)
	}
}

// Wider generations were a wrong guess only if the packet that ended them
// stayed lost. One that the wide generation's repair rebuilt within the wait,
// or that came late, costs the next widening nothing; one still missing when
// the wait is over doubles what the next takes. A rest is set back by any of
// them: the path loses, and a stream with no repairs would have lost.
func TestWideningIsAWrongGuessOnlyIfItsMissingPacketStaysMissing(t *testing.T) {
	const target, wait = 1e-3, 60 * time.Millisecond
	t0 := time.Unix(1000, 0)
	rested := func() (*calm, uint64) {
		c := new(calm)
		if c.look(4000, 4000, 0, t0, wait, target) != calmRest {
			t.Fatal("not at rest after 4000 clean packets")
		}
		return c, c.wide
	}

	c, need := rested()
	if c.look(4009, 4010, 0, t0.Add(time.Millisecond), wait, target) != 0 {
		t.Fatal("still at rest with a packet missing")
	}
	c.look(4029, 4030, 1, t0.Add(30*time.Millisecond), wait, target) // the repair came: rebuilt
	c.look(4099, 4100, 1, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != need || c.bare != 2*need {
		t.Fatalf("a packet rebuilt within the wait: widening takes %d clean packets and a rest %d, want %d and %d", c.wide, c.bare, need, 2*need)
	}
	if got := c.look(4099+3000, 4100+3000, 1, t0.Add(time.Second), wait, target); got != calmWide {
		t.Fatalf("3090 clean packets after it: the path has earned %d, want wider generations and no rest", got)
	}
	if got := c.look(4099+6000, 4100+6000, 1, t0.Add(2*time.Second), wait, target); got != calmRest {
		t.Fatalf("6090 clean packets after it: the path has earned %d, want a rest", got)
	}

	c, need = rested()
	c.look(4009, 4010, 0, t0.Add(time.Millisecond), wait, target)
	c.look(4030, 4030, 0, t0.Add(30*time.Millisecond), wait, target) // it was late, and came
	c.look(4100, 4100, 0, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != need || c.clean != 90 {
		t.Fatalf("a late packet: widening takes %d clean packets where it took %d, and %d are counted since, want 90", c.wide, need, c.clean)
	}

	c, need = rested()
	c.look(4009, 4010, 0, t0.Add(time.Millisecond), wait, target)
	c.look(4029, 4030, 0, t0.Add(30*time.Millisecond), wait, target)
	if c.wide != need {
		t.Fatal("judged before the wait was over")
	}
	c.look(4099, 4100, 0, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != 2*need || c.bare != 2*need {
		t.Fatalf("a packet still missing after the wait: widening takes %d and a rest %d, want %d", c.wide, c.bare, 2*need)
	}
	c.look(4199, 4200, 1, t0.Add(500*time.Millisecond), wait, target) // rebuilt a round trip later: too late to matter
	if c.wide != 2*need {
		t.Fatalf("a repair long after the wait changed the count to %d", c.wide)
	}

	c, need = rested()
	c.look(4008, 4010, 1, t0.Add(time.Millisecond), wait, target) // two gone from one generation: one repair rebuilds one
	c.look(4098, 4100, 1, t0.Add(100*time.Millisecond), wait, target)
	if c.wide != 2*need {
		t.Fatalf("two missing and one rebuilt: widening takes %d, want %d", c.wide, 2*need)
	}
}

// A new session's counts begin again and are not a loss.
func TestANewSessionsCountsBeginAgain(t *testing.T) {
	var c calm
	c.look(4000, 4000, 7, time.Time{}, 0, 1e-3)
	if c.look(50, 50, 0, time.Time{}, 0, 1e-3) != calmRest || c.look(60, 60, 0, time.Time{}, 0, 1e-3) != calmRest {
		t.Fatal("a new session, its counts beginning again, ended the rest")
	}
}

// feedFEC sends n small datagrams one way over a link pair with FEC on,
// decoding every datagram on the receiving end.
func feedFEC(t *testing.T, srv, cli *Link, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		out, err := srv.Encode([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range out {
			if _, err := cli.Decode(w); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestFECAskRestsAndStirsOnRealLinks is the link-level equivalent of upstream's
// TestRepairsStopOnACleanPathAndComeBackWithTheFirstLoss: on a clean path ask
// comes to ask the peer to rest (r == 0), the first packet missing stirs the
// path at once, and the next ask sends repairs again. It also covers
// fecReported.due and fecAsk.again without a server or a client.
func TestFECAskRestsAndStirsOnRealLinks(t *testing.T) {
	cli, srv := pairLinks(t)
	cli.EnableFEC(8, 1)
	srv.EnableFEC(8, 1)
	f := FECConfig{
		Enabled:        true,
		MaxGen:         8,
		FlushInterval:  20 * time.Millisecond,
		ResidualTarget: 0.05, // a rest after 61 clean packets
	}
	// Before anything has arrived nothing is counted: the peer keeps to the
	// least, and the generation size is the configured one.
	var rest calm
	wire, r, _, symbols, k := f.ask(cli, &rest)
	if wire == nil || r != -1 || symbols != 0 || rest.level != 0 {
		t.Fatalf("first ask on an empty session: r=%d symbols=%d level=%d", r, symbols, rest.level)
	}
	if k != 8 {
		t.Fatalf("first ask sized by generation %d, want 8", k)
	}
	// A clean path rests after 3/target+1 packets.
	feedFEC(t, srv, cli, 80)
	got, of := cli.Arrived()
	if got != of || got < 61 {
		t.Fatalf("after 80 clean datagrams arrived %d of %d", got, of)
	}
	wire, r, _, symbols, _ = f.ask(cli, &rest)
	if wire == nil || r != 0 || rest.level != calmRest {
		t.Fatalf("after enough clean packets: r=%d level=%d, want rest", r, rest.level)
	}
	if symbols == 0 {
		t.Fatal("symbols were counted as zero on a session that received FEC data")
	}
	// One datagram lost ends the rest at once, and the next ask sends repairs
	// again.
	if _, err := srv.Encode([]byte{0xEE}); err != nil { // dropped on the way
		t.Fatal(err)
	}
	// A trailing loss is only seen once a later packet passes it.
	feedFEC(t, srv, cli, 2)
	if !f.stirred(cli, &rest) {
		t.Fatal("a missing packet did not stir a path at rest")
	}
	wire, r, _, _, _ = f.ask(cli, &rest)
	if wire == nil || r < 1 {
		t.Fatalf("after the loss the peer was asked to send %d repairs, want at least 1", r)
	}
	if f.stirred(cli, &rest) {
		t.Fatal("stirred again with nothing missing since the last look")
	}

	// what was asked is asked again on a session in place of the first.
	checkAgain := func(a fecAsk, wantRedundancy, wantPPM int, wantRest bool) {
		t.Helper()
		b := a.again(cli, 1)
		evs, err := srv.Decode(b)
		if err != nil {
			t.Fatalf("decode again: %v", err)
		}
		evs = withoutAnswer(evs)
		if len(evs) != 1 || evs[0].Type != EventFecCfg {
			t.Fatalf("again delivered %+v, want FECCFG redundancy %d loss %d ppm", evs, wantRedundancy, wantPPM)
		}
		// the loss travels as a Q16 fraction, so it comes back within a few ppm.
		d := evs[0].LossPPM - wantPPM
		if d < 0 {
			d = -d
		}
		if evs[0].Redundancy != wantRedundancy || d > 10 {
			t.Fatalf("again delivered %+v, want FECCFG redundancy %d loss %d ppm", evs, wantRedundancy, wantPPM)
		}
		if srv.Resting() != wantRest {
			t.Fatalf("again left the peer resting=%v, want %v", srv.Resting(), wantRest)
		}
	}
	checkAgain(fecAsk{rest: true}, 1, 0, true)
	checkAgain(fecAsk{wide: true, r: 2, loss: 0.01}, 2, 10000, false)
	checkAgain(fecAsk{r: 3, loss: 0.002}, 3, 2000, false)

	// fecReported: a link's first report always goes; nothing new arriving
	// says nothing new; a symbol arriving or another link brings the next.
	var rep fecReported
	if !rep.due(cli) {
		t.Fatal("the first report on a link was not due")
	}
	if rep.due(cli) {
		t.Fatal("a report was due with no symbol arrived since the last")
	}
	if _, err := srv.Encode([]byte{0xAB}); err != nil {
		t.Fatal(err)
	}
	before := cli.SymbolsArrived()
	feedFEC(t, srv, cli, 1)
	if cli.SymbolsArrived() == before {
		t.Fatal("no symbol was counted from a FEC data frame")
	}
	if !rep.due(cli) {
		t.Fatal("a report was not due after a symbol arrived")
	}
	other, _ := pairLinks(t)
	if !rep.due(other) {
		t.Fatal("the first report on another link was not due")
	}
}
